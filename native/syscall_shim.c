#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_FDS 65536

static pthread_mutex_t trace_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t operation_mutex = PTHREAD_MUTEX_INITIALIZER;
static int trace_fd = -1;
static uint64_t sequence = 0;
static char root[4096];
static size_t root_len;
static char *fd_paths[MAX_FDS];
static int fd_flags[MAX_FDS];
static pthread_once_t trace_once = PTHREAD_ONCE_INIT;
static int pause_enabled;
static int pause_triggered;
static int sst_sync_seen;
static char pause_ready[4096];
static char pause_release[4096];

static void record_event(const char *json, size_t len) {
  if (trace_fd < 0 || len == 0) return;
  uint64_t number = ++sequence;
  char prefix[64];
  int prefix_len = snprintf(prefix, sizeof(prefix), "{\"seq\":%llu,\"event_id\":\"e%llu\",", (unsigned long long)number, (unsigned long long)number);
  if (prefix_len <= 0) return;
  syscall(SYS_write, trace_fd, prefix, (size_t)prefix_len);
  syscall(SYS_write, trace_fd, json, len);
  syscall(SYS_write, trace_fd, "}\n", 2);
}

static void json_string(char *out, size_t cap, const char *value) {
  size_t used = 0;
  if (cap < 3) return;
  out[used++] = '"';
  if (value != NULL) {
    for (const unsigned char *p = (const unsigned char *)value; *p && used + 7 < cap; ++p) {
      if (*p == '"' || *p == '\\') {
        out[used++] = '\\';
        out[used++] = (char)*p;
      } else if (*p < 0x20) {
        int n = snprintf(out + used, cap - used, "\\u%04x", *p);
        used += (size_t)n;
      } else {
        out[used++] = (char)*p;
      }
    }
  }
  out[used++] = '"';
  out[used] = '\0';
}

static const char *relative_path(const char *path, char *storage, size_t cap) {
  if (path == NULL) return NULL;
  if (root_len > 0 && strncmp(path, root, root_len) == 0) {
    if (path[root_len] == '\0') {
      snprintf(storage, cap, ".");
      return storage;
    }
    if (path[root_len] == '/') {
      snprintf(storage, cap, "%s", path + root_len + 1);
      return storage;
    }
  }
  return path;
}

static const char *path_basename(const char *path) {
  if (path == NULL) return NULL;
  const char *slash = strrchr(path, '/');
  return slash == NULL ? path : slash + 1;
}

static int is_sst_path(const char *path) {
  const char *base = path_basename(path);
  if (base == NULL) return 0;
  const size_t length = strlen(base);
  return length >= 4 &&
         (strcmp(base + length - 4, ".ldb") == 0 || strcmp(base + length - 4, ".sst") == 0);
}

static int is_manifest_path(const char *path) {
  const char *base = path_basename(path);
  return base != NULL && strncmp(base, "MANIFEST-", 9) == 0;
}

static void write_all_raw(int fd, const char *data, size_t length) {
  while (length > 0) {
    ssize_t written = syscall(SYS_write, fd, data, length);
    if (written <= 0) _exit(126);
    data += written;
    length -= (size_t)written;
  }
}

static void pause_before_manifest_write(const char *path) {
  if (!pause_enabled || pause_triggered || !sst_sync_seen || !is_manifest_path(path)) return;
  pause_triggered = 1;
  char storage[4096], json_path[4200], payload[8192];
  const char *relative = relative_path(path, storage, sizeof(storage));
  json_string(json_path, sizeof(json_path), relative);
  int length = snprintf(payload, sizeof(payload),
                        "{\"trigger\":\"sst-sync-before-manifest-write\","
                        "\"last_trace_event_id\":\"e%llu\",\"manifest_path\":%s}\n",
                        (unsigned long long)sequence, json_path);
  if (length <= 0 || (size_t)length >= sizeof(payload)) _exit(126);
  int fd = (int)syscall(SYS_openat, AT_FDCWD, pause_ready,
                        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) _exit(126);
  write_all_raw(fd, payload, (size_t)length);
  syscall(SYS_close, fd);
  for (;;) {
    if (syscall(SYS_faccessat, AT_FDCWD, pause_release, F_OK, 0) == 0) return;
    const struct timespec delay = {0, 10000000};
    syscall(SYS_nanosleep, &delay, NULL);
  }
}

static void set_fd_path(int fd, const char *path) {
  if (fd < 0 || fd >= MAX_FDS) return;
  free(fd_paths[fd]);
  fd_paths[fd] = path == NULL ? NULL : strdup(path);
  fd_flags[fd] = 0;
}

static void get_fd_path(int fd, char *storage, size_t cap) {
  if (cap == 0) return;
  storage[0] = '\0';
  if (fd >= 0 && fd < MAX_FDS && fd_paths[fd] != NULL) {
    snprintf(storage, cap, "%s", fd_paths[fd]);
    return;
  }
  char proc[64];
  char target[4096];
  snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
  ssize_t n = readlink(proc, target, sizeof(target) - 1);
  if (n < 0) return;
  target[n] = '\0';
  char resolved[4096];
  snprintf(storage, cap, "%s", relative_path(target, resolved, sizeof(resolved)));
}

static void initialize_once(void) {
  const char *trace_path = getenv("CROSSLAYER_TRACE");
  const char *root_value = getenv("CROSSLAYER_DB_ROOT");
  const char *pause_mode = getenv("CROSSLAYER_PAUSE_MODE");
  const char *ready_path = getenv("CROSSLAYER_PAUSE_READY");
  const char *release_path = getenv("CROSSLAYER_PAUSE_RELEASE");
  if (root_value != NULL) {
    snprintf(root, sizeof(root), "%s", root_value);
    root_len = strlen(root);
    while (root_len > 1 && root[root_len - 1] == '/') root[--root_len] = '\0';
  }
  if (pause_mode != NULL) {
    if (trace_path == NULL || ready_path == NULL || release_path == NULL ||
        strcmp(pause_mode, "sst-sync-before-manifest-write") != 0) {
      static const char message[] = "crosslayer pause configuration is incomplete or unsupported\n";
      syscall(SYS_write, STDERR_FILENO, message, sizeof(message) - 1);
      _exit(125);
    }
    snprintf(pause_ready, sizeof(pause_ready), "%s", ready_path);
    snprintf(pause_release, sizeof(pause_release), "%s", release_path);
    pause_enabled = 1;
  }
  if (trace_path == NULL) return;
  trace_fd = (int)syscall(SYS_openat, AT_FDCWD, trace_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
}

static void initialize(void) {
  pthread_once(&trace_once, initialize_once);
}

static void base64(const char *data, size_t len, char *out, size_t cap) {
  static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t used = 0;
  for (size_t i = 0; i < len && used + 5 <= cap; i += 3) {
    uint32_t value = (unsigned char)data[i] << 16;
    if (i + 1 < len) value |= (unsigned char)data[i + 1] << 8;
    if (i + 2 < len) value |= (unsigned char)data[i + 2];
    out[used++] = table[(value >> 18) & 63];
    out[used++] = table[(value >> 12) & 63];
    out[used++] = i + 1 < len ? table[(value >> 6) & 63] : '=';
    out[used++] = i + 2 < len ? table[value & 63] : '=';
  }
  out[used] = '\0';
}

static void record_write_event(int fd, const char *path, const char *type, const char *data,
                               size_t length, long long offset, int return_code) {
  size_t encoded_cap = 4 * ((length + 2) / 3) + 1;
  char *encoded = malloc(encoded_cap);
  size_t event_cap = encoded_cap + 8192;
  char *event = malloc(event_cap);
  if (encoded == NULL || event == NULL) {
    free(encoded);
    free(event);
    return;
  }
  base64(data, length, encoded, encoded_cap);
  int n = snprintf(event, event_cap, "\"type\":\"%s\",\"return_code\":%d,\"fd\":%d,\"path\":%s,\"offset\":%lld,\"length\":%zu,\"data_b64\":\"%s\"", type, return_code, fd, path, offset, length, encoded);
  if (n > 0) record_event(event, strnlen(event, event_cap));
  free(encoded);
  free(event);
}

void crosslayer_record_ack(uint64_t seqno) {
  initialize();
  if (trace_fd < 0) return;
  char event[160];
  snprintf(event, sizeof(event), "\"type\":\"ack\",\"return_code\":0,\"metadata\":{\"seqno\":%llu}", (unsigned long long)seqno);
  pthread_mutex_lock(&operation_mutex);
  pthread_mutex_lock(&trace_mutex);
  record_event(event, strlen(event));
  pthread_mutex_unlock(&trace_mutex);
  pthread_mutex_unlock(&operation_mutex);
}

int open(const char *path, int flags, ...) {
  static int (*real_open)(const char *, int, ...) = NULL;
  if (real_open == NULL) real_open = dlsym(RTLD_NEXT, "open");
  mode_t mode = 0;
  if (flags & O_CREAT) {
    va_list args;
    va_start(args, flags);
    mode = (mode_t)va_arg(args, int);
    va_end(args);
  }
  pthread_mutex_lock(&operation_mutex);
  int result = real_open(path, flags, mode);
  int saved_errno = errno;
  initialize();
  if (trace_fd >= 0) {
    char storage[4096], json_path[4200], event[9000];
    const char *rel = relative_path(path, storage, sizeof(storage));
    json_string(json_path, sizeof(json_path), rel);
    snprintf(event, sizeof(event), "\"type\":\"open\",\"return_code\":%d,\"fd\":%d,\"path\":%s,\"metadata\":{\"flags\":%d}", result < 0 ? -1 : 0, result, json_path, flags);
    pthread_mutex_lock(&trace_mutex);
    record_event(event, strlen(event));
    if (result >= 0) {
      set_fd_path(result, rel);
      if (result >= 0 && result < MAX_FDS) fd_flags[result] = flags;
    }
    pthread_mutex_unlock(&trace_mutex);
  }
  pthread_mutex_unlock(&operation_mutex);
  errno = saved_errno;
  return result;
}

int open64(const char *path, int flags, ...) {
  static int (*real_open64)(const char *, int, ...) = NULL;
  if (real_open64 == NULL) real_open64 = dlsym(RTLD_NEXT, "open64");
  mode_t mode = 0;
  if (flags & O_CREAT) {
    va_list args;
    va_start(args, flags);
    mode = (mode_t)va_arg(args, int);
    va_end(args);
  }
  pthread_mutex_lock(&operation_mutex);
  int result = real_open64(path, flags, mode);
  int saved_errno = errno;
  initialize();
  if (trace_fd >= 0) {
    char storage[4096], json_path[4200], event[9000];
    const char *rel = relative_path(path, storage, sizeof(storage));
    json_string(json_path, sizeof(json_path), rel);
    snprintf(event, sizeof(event), "\"type\":\"open\",\"return_code\":%d,\"fd\":%d,\"path\":%s,\"metadata\":{\"flags\":%d}", result < 0 ? -1 : 0, result, json_path, flags);
    pthread_mutex_lock(&trace_mutex);
    record_event(event, strlen(event));
    if (result >= 0) {
      set_fd_path(result, rel);
      if (result >= 0 && result < MAX_FDS) fd_flags[result] = flags;
    }
    pthread_mutex_unlock(&trace_mutex);
  }
  pthread_mutex_unlock(&operation_mutex);
  errno = saved_errno;
  return result;
}

static long long current_write_offset(int fd) {
  if (fd >= 0 && fd < MAX_FDS && (fd_flags[fd] & O_APPEND)) {
    struct stat status;
    if (fstat(fd, &status) == 0) return (long long)status.st_size;
    return -1;
  }
  return (long long)lseek(fd, 0, SEEK_CUR);
}

ssize_t write(int fd, const void *buffer, size_t count) {
  static ssize_t (*real_write)(int, const void *, size_t) = NULL;
  if (real_write == NULL) real_write = dlsym(RTLD_NEXT, "write");
  initialize();
  if (fd == trace_fd) return real_write(fd, buffer, count);
  pthread_mutex_lock(&operation_mutex);
  char storage[4096], json_path[4200];
  get_fd_path(fd, storage, sizeof(storage));
  pause_before_manifest_write(storage);
  long long offset = current_write_offset(fd);
  ssize_t result = real_write(fd, buffer, count);
  int saved_errno = errno;
  if (trace_fd >= 0) {
    json_string(json_path, sizeof(json_path), storage);
    record_write_event(fd, json_path, "write", buffer, result > 0 ? (size_t)result : 0, offset, result < 0 ? -1 : 0);
  }
  pthread_mutex_unlock(&operation_mutex);
  errno = saved_errno;
  return result;
}

ssize_t pwrite(int fd, const void *buffer, size_t count, off_t offset) {
  static ssize_t (*real_pwrite)(int, const void *, size_t, off_t) = NULL;
  if (real_pwrite == NULL) real_pwrite = dlsym(RTLD_NEXT, "pwrite");
  initialize();
  if (fd == trace_fd) return real_pwrite(fd, buffer, count, offset);
  pthread_mutex_lock(&operation_mutex);
  char storage[4096], json_path[4200];
  get_fd_path(fd, storage, sizeof(storage));
  pause_before_manifest_write(storage);
  ssize_t result = real_pwrite(fd, buffer, count, offset);
  int saved_errno = errno;
  if (trace_fd >= 0) {
    json_string(json_path, sizeof(json_path), storage);
    record_write_event(fd, json_path, "pwrite", buffer, result > 0 ? (size_t)result : 0, (long long)offset, result < 0 ? -1 : 0);
  }
  pthread_mutex_unlock(&operation_mutex);
  errno = saved_errno;
  return result;
}

int fsync(int fd) {
  static int (*real_fsync)(int) = NULL;
  if (real_fsync == NULL) real_fsync = dlsym(RTLD_NEXT, "fsync");
  pthread_mutex_lock(&operation_mutex);
  int result = real_fsync(fd);
  int saved_errno = errno;
  initialize();
  if (trace_fd >= 0) {
    char storage[4096], json_path[4200], event[9000];
    get_fd_path(fd, storage, sizeof(storage));
    json_string(json_path, sizeof(json_path), storage);
    snprintf(event, sizeof(event), "\"type\":\"fsync\",\"return_code\":%d,\"fd\":%d,\"path\":%s", result == 0 ? 0 : -1, fd, json_path);
    pthread_mutex_lock(&trace_mutex);
    record_event(event, strlen(event));
    pthread_mutex_unlock(&trace_mutex);
    if (result == 0 && is_sst_path(storage)) sst_sync_seen = 1;
  }
  pthread_mutex_unlock(&operation_mutex);
  errno = saved_errno;
  return result;
}

int fdatasync(int fd) {
  static int (*real_fdatasync)(int) = NULL;
  if (real_fdatasync == NULL) real_fdatasync = dlsym(RTLD_NEXT, "fdatasync");
  pthread_mutex_lock(&operation_mutex);
  int result = real_fdatasync(fd);
  int saved_errno = errno;
  initialize();
  if (trace_fd >= 0) {
    char storage[4096], json_path[4200], event[9000];
    get_fd_path(fd, storage, sizeof(storage));
    json_string(json_path, sizeof(json_path), storage);
    snprintf(event, sizeof(event), "\"type\":\"fdatasync\",\"return_code\":%d,\"fd\":%d,\"path\":%s", result == 0 ? 0 : -1, fd, json_path);
    pthread_mutex_lock(&trace_mutex);
    record_event(event, strlen(event));
    pthread_mutex_unlock(&trace_mutex);
    if (result == 0 && is_sst_path(storage)) sst_sync_seen = 1;
  }
  pthread_mutex_unlock(&operation_mutex);
  errno = saved_errno;
  return result;
}

int rename(const char *old_path, const char *new_path) {
  static int (*real_rename)(const char *, const char *) = NULL;
  if (real_rename == NULL) real_rename = dlsym(RTLD_NEXT, "rename");
  pthread_mutex_lock(&operation_mutex);
  int result = real_rename(old_path, new_path);
  int saved_errno = errno;
  initialize();
  if (trace_fd >= 0) {
    char old_storage[4096], new_storage[4096], old_json[4200], new_json[4200], event[10000];
    json_string(old_json, sizeof(old_json), relative_path(old_path, old_storage, sizeof(old_storage)));
    json_string(new_json, sizeof(new_json), relative_path(new_path, new_storage, sizeof(new_storage)));
    snprintf(event, sizeof(event), "\"type\":\"rename\",\"return_code\":%d,\"path\":%s,\"metadata\":{\"new_path\":%s}", result == 0 ? 0 : -1, old_json, new_json);
    pthread_mutex_lock(&trace_mutex);
    record_event(event, strlen(event));
    pthread_mutex_unlock(&trace_mutex);
  }
  pthread_mutex_unlock(&operation_mutex);
  errno = saved_errno;
  return result;
}

int unlink(const char *path) {
  static int (*real_unlink)(const char *) = NULL;
  if (real_unlink == NULL) real_unlink = dlsym(RTLD_NEXT, "unlink");
  pthread_mutex_lock(&operation_mutex);
  int result = real_unlink(path);
  int saved_errno = errno;
  initialize();
  if (trace_fd >= 0) {
    char storage[4096], json_path[4200], event[9000];
    json_string(json_path, sizeof(json_path), relative_path(path, storage, sizeof(storage)));
    snprintf(event, sizeof(event), "\"type\":\"unlink\",\"return_code\":%d,\"path\":%s", result == 0 ? 0 : -1, json_path);
    pthread_mutex_lock(&trace_mutex);
    record_event(event, strlen(event));
    pthread_mutex_unlock(&trace_mutex);
  }
  pthread_mutex_unlock(&operation_mutex);
  errno = saved_errno;
  return result;
}

int truncate(const char *path, off_t length) {
  static int (*real_truncate)(const char *, off_t) = NULL;
  if (real_truncate == NULL) real_truncate = dlsym(RTLD_NEXT, "truncate");
  pthread_mutex_lock(&operation_mutex);
  int result = real_truncate(path, length);
  int saved_errno = errno;
  initialize();
  if (trace_fd >= 0) {
    char storage[4096], json_path[4200], event[9000];
    json_string(json_path, sizeof(json_path), relative_path(path, storage, sizeof(storage)));
    snprintf(event, sizeof(event), "\"type\":\"truncate\",\"return_code\":%d,\"path\":%s,\"length\":%lld", result == 0 ? 0 : -1, json_path, (long long)length);
    pthread_mutex_lock(&trace_mutex);
    record_event(event, strlen(event));
    pthread_mutex_unlock(&trace_mutex);
  }
  pthread_mutex_unlock(&operation_mutex);
  errno = saved_errno;
  return result;
}

int ftruncate(int fd, off_t length) {
  static int (*real_ftruncate)(int, off_t) = NULL;
  if (real_ftruncate == NULL) real_ftruncate = dlsym(RTLD_NEXT, "ftruncate");
  pthread_mutex_lock(&operation_mutex);
  int result = real_ftruncate(fd, length);
  int saved_errno = errno;
  initialize();
  if (trace_fd >= 0) {
    char storage[4096], json_path[4200], event[9000];
    get_fd_path(fd, storage, sizeof(storage));
    json_string(json_path, sizeof(json_path), storage);
    snprintf(event, sizeof(event), "\"type\":\"truncate\",\"return_code\":%d,\"fd\":%d,\"path\":%s,\"length\":%lld", result == 0 ? 0 : -1, fd, json_path, (long long)length);
    pthread_mutex_lock(&trace_mutex);
    record_event(event, strlen(event));
    if (result == 0) set_fd_path(fd, storage);
    pthread_mutex_unlock(&trace_mutex);
  }
  pthread_mutex_unlock(&operation_mutex);
  errno = saved_errno;
  return result;
}

int close(int fd) {
  static int (*real_close)(int) = NULL;
  if (real_close == NULL) real_close = dlsym(RTLD_NEXT, "close");
  initialize();
  if (trace_fd >= 0 && fd != trace_fd) {
    pthread_mutex_lock(&operation_mutex);
    char storage[4096], json_path[4200], event[9000];
    get_fd_path(fd, storage, sizeof(storage));
    json_string(json_path, sizeof(json_path), storage);
    int result = real_close(fd);
    int saved_errno = errno;
    snprintf(event, sizeof(event), "\"type\":\"close\",\"return_code\":%d,\"fd\":%d,\"path\":%s", result == 0 ? 0 : -1, fd, json_path);
    pthread_mutex_lock(&trace_mutex);
    record_event(event, strlen(event));
    set_fd_path(fd, NULL);
    pthread_mutex_unlock(&trace_mutex);
    pthread_mutex_unlock(&operation_mutex);
    errno = saved_errno;
    return result;
  }
  return real_close(fd);
}
