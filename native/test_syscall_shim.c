#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "syscall_shim.c"

static void require(int condition, const char *message) {
  if (!condition) {
    fputs(message, stderr);
    fputc('\n', stderr);
    exit(1);
  }
}

static int decode_char(char value) {
  if (value >= 'A' && value <= 'Z') return value - 'A';
  if (value >= 'a' && value <= 'z') return value - 'a' + 26;
  if (value >= '0' && value <= '9') return value - '0' + 52;
  if (value == '+') return 62;
  if (value == '/') return 63;
  return -1;
}

int main(void) {
  char input[256];
  char encoded[4 * ((sizeof(input) + 2) / 3) + 1];
  unsigned char decoded[256];
  for (size_t length = 1; length <= sizeof(input); ++length) {
    for (size_t index = 0; index < length; ++index) input[index] = (char)(index * 37 + length);
    base64(input, length, encoded, sizeof(encoded));
    size_t encoded_length = strlen(encoded);
    require(encoded_length == 4 * ((length + 2) / 3), "incorrect base64 length");
    size_t decoded_length = 0;
    for (size_t index = 0; index < encoded_length; index += 4) {
      int a = decode_char(encoded[index]);
      int b = decode_char(encoded[index + 1]);
      int c = encoded[index + 2] == '=' ? 0 : decode_char(encoded[index + 2]);
      int d = encoded[index + 3] == '=' ? 0 : decode_char(encoded[index + 3]);
      require(a >= 0 && b >= 0 && c >= 0 && d >= 0, "invalid base64 character");
      uint32_t value = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
      decoded[decoded_length++] = (unsigned char)(value >> 16);
      if (encoded[index + 2] != '=') decoded[decoded_length++] = (unsigned char)(value >> 8);
      if (encoded[index + 3] != '=') decoded[decoded_length++] = (unsigned char)value;
    }
    require(decoded_length == length, "incorrect decoded length");
    require(memcmp(input, decoded, length) == 0, "base64 payload mismatch");
  }
  snprintf(root, sizeof(root), "/tmp/db");
  root_len = strlen(root);
  char path_storage[64];
  require(strcmp(relative_path("/tmp/db", path_storage, sizeof(path_storage)), ".") == 0, "root path was not normalized");
  require(strcmp(relative_path("/tmp/db/000001.log", path_storage, sizeof(path_storage)), "000001.log") == 0, "child path was not normalized");
  require(strcmp(relative_path("/tmp/db-other/log", path_storage, sizeof(path_storage)), "/tmp/db-other/log") == 0, "path prefix matched outside root");
  require(relative_path(NULL, path_storage, sizeof(path_storage)) == NULL, "null path was not preserved");
  require(is_sst_path("/tmp/db/000007.ldb"), "LevelDB SST path was not recognized");
  require(is_sst_path("000008.sst"), "generic SST path was not recognized");
  require(!is_sst_path("/tmp/db/000007.ldb.tmp"), "temporary SST path was recognized");
  require(is_manifest_path("/tmp/db/MANIFEST-000002"), "MANIFEST path was not recognized");
  require(!is_manifest_path("/tmp/db/NOT-MANIFEST-000002"), "non-MANIFEST path was recognized");
  puts("base64, path boundary, and pause trigger tests passed");
  return 0;
}
