#include <leveldb/c.h>
#include <leveldb/db.h>
#include <leveldb/filter_policy.h>

#ifdef __linux__
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

std::string hex(const char* data, size_t length) {
  static const char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(length * 2);
  for (size_t i = 0; i < length; ++i) {
    const unsigned char byte = static_cast<unsigned char>(data[i]);
    result.push_back(digits[byte >> 4]);
    result.push_back(digits[byte & 15]);
  }
  return result;
}

std::string json_string(const std::string& value) {
  std::ostringstream out;
  out << '"';
  for (const unsigned char byte : value) {
    if (byte == '"' || byte == '\\') out << '\\' << static_cast<char>(byte);
    else if (byte < 0x20) out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(byte) << std::dec;
    else out << static_cast<char>(byte);
  }
  out << '"';
  return out.str();
}

void record_ack(uint64_t seqno) {
#ifdef __linux__
  auto callback = reinterpret_cast<void (*)(uint64_t)>(dlsym(RTLD_DEFAULT, "crosslayer_record_ack"));
  if (callback != nullptr) callback(seqno);
#else
  (void)seqno;
#endif
}

void require_no_error(char* error) {
  if (error == nullptr) return;
  const std::string message(error);
  leveldb_free(error);
  throw std::runtime_error(message);
}

void populate(const std::string& path, int count, bool sync, size_t write_buffer_size) {
  leveldb_options_t* options = leveldb_options_create();
  leveldb_options_set_create_if_missing(options, 1);
  leveldb_options_set_paranoid_checks(options, 1);
  leveldb_options_set_compression(options, leveldb_no_compression);
  leveldb_options_set_write_buffer_size(options, write_buffer_size);
  leveldb_options_set_max_open_files(options, 64);
  char* error = nullptr;
  leveldb_t* db = leveldb_open(options, path.c_str(), &error);
  require_no_error(error);
  if (db == nullptr) throw std::runtime_error("leveldb_open returned null");
  leveldb_writeoptions_t* write_options = leveldb_writeoptions_create();
  leveldb_writeoptions_set_sync(write_options, sync ? 1 : 0);
  for (int i = 0; i < count; ++i) {
    std::ostringstream key_stream;
    key_stream << "key-" << std::setw(6) << std::setfill('0') << i;
    const std::string key = key_stream.str();
    const std::string value = "value-" + key + "-" + std::string(32, 'x');
    leveldb_put(db, write_options, key.data(), key.size(), value.data(), value.size(), &error);
    require_no_error(error);
    record_ack(static_cast<uint64_t>(i + 1));
    std::cout << "{\"seqno\":" << i + 1 << ",\"key\":" << json_string(key)
              << ",\"value_hex\":\"" << hex(value.data(), value.size())
              << "\",\"acknowledged\":true,\"sync\":" << (sync ? "true" : "false") << "}\n";
  }
  leveldb_writeoptions_destroy(write_options);
  leveldb_close(db);
  leveldb_options_destroy(options);
}

void pause_after_sync_put(const std::string& path) {
  leveldb_options_t* options = leveldb_options_create();
  leveldb_options_set_create_if_missing(options, 1);
  leveldb_options_set_paranoid_checks(options, 1);
  leveldb_options_set_compression(options, leveldb_no_compression);
  char* error = nullptr;
  leveldb_t* db = leveldb_open(options, path.c_str(), &error);
  require_no_error(error);
  if (db == nullptr) throw std::runtime_error("leveldb_open returned null");
  leveldb_writeoptions_t* write_options = leveldb_writeoptions_create();
  leveldb_writeoptions_set_sync(write_options, 1);
  const std::string key = "key-000000";
  const std::string value = "durable-before-crash";
  leveldb_put(db, write_options, key.data(), key.size(), value.data(), value.size(), &error);
  require_no_error(error);
  record_ack(1);
  std::cout << "{\"seqno\":1,\"key\":\"" << key << "\",\"value_hex\":\""
            << hex(value.data(), value.size())
            << "\",\"acknowledged\":true,\"sync\":true}\n" << std::flush;
  std::cout << "CRASH_READY\n" << std::flush;
  for (;;) std::this_thread::sleep_for(std::chrono::seconds(60));
}

void sync_directory(const std::string& path) {
#ifdef __linux__
  const int fd = open(path.c_str(), O_RDONLY | O_DIRECTORY);
  if (fd < 0) throw std::runtime_error("open directory for fsync failed");
  if (fsync(fd) != 0) throw std::runtime_error("fsync directory failed");
  close(fd);
#else
  (void)path;
  throw std::runtime_error("directory fsync requires Linux");
#endif
}

void repair_then_pause(const std::string& path) {
  populate(path, 1, true, 65536);
  sync_directory(path);
  if (!std::filesystem::remove(std::filesystem::path(path) / "CURRENT")) {
    throw std::runtime_error("remove CURRENT failed");
  }
  sync_directory(path);
  std::cout << "CURRENT_DELETED\n" << std::flush;
  std::cout << "REPAIR_BEGIN\n" << std::flush;
  leveldb_options_t* options = leveldb_options_create();
  leveldb_options_set_create_if_missing(options, 0);
  leveldb_options_set_paranoid_checks(options, 1);
  leveldb_options_set_compression(options, leveldb_no_compression);
  char* error = nullptr;
  leveldb_repair_db(options, path.c_str(), &error);
  require_no_error(error);
  leveldb_options_destroy(options);
  std::cout << "REPAIR_RETURNED\n" << std::flush;
  std::cout << "CRASH_READY\n" << std::flush;
  for (;;) std::this_thread::sleep_for(std::chrono::seconds(60));
}

void populate_sst_with_wal_tail(const std::string& path, bool snappy, bool bloom) {
  constexpr int kInitialKeyCount = 128;
  leveldb_options_t* options = leveldb_options_create();
  leveldb_options_set_create_if_missing(options, 1);
  leveldb_options_set_paranoid_checks(options, 1);
  leveldb_options_set_compression(options, snappy ? leveldb_snappy_compression : leveldb_no_compression);
  leveldb_filterpolicy_t* filter_policy = bloom ? leveldb_filterpolicy_create_bloom(10) : nullptr;
  if (filter_policy != nullptr) leveldb_options_set_filter_policy(options, filter_policy);
  char* error = nullptr;
  leveldb_t* db = leveldb_open(options, path.c_str(), &error);
  require_no_error(error);
  if (db == nullptr) throw std::runtime_error("leveldb_open returned null");
  leveldb_writeoptions_t* write_options = leveldb_writeoptions_create();
  leveldb_writeoptions_set_sync(write_options, 1);
  for (int i = 0; i < kInitialKeyCount; ++i) {
    std::ostringstream key_stream;
    key_stream << "k" << std::setw(3) << std::setfill('0') << i;
    const std::string key = key_stream.str();
    const std::string value = "value-" + key + "-" + std::string(48, 'x');
    leveldb_put(db, write_options, key.data(), key.size(), value.data(), value.size(), &error);
    require_no_error(error);
  }
  leveldb_compact_range(db, nullptr, 0, nullptr, 0);

  bool has_table = false;
  uint64_t log_size_before_tail = 0;
  for (const auto& entry : std::filesystem::directory_iterator(path)) {
    if (!entry.is_regular_file()) continue;
    if (entry.path().extension() == ".ldb") has_table = true;
    if (entry.path().extension() == ".log") {
      const uint64_t size = entry.file_size();
      if (size > log_size_before_tail) log_size_before_tail = size;
    }
  }
  if (!has_table) throw std::runtime_error("compact range produced no SST");

  leveldb_readoptions_t* read_options = leveldb_readoptions_create();
  leveldb_readoptions_set_verify_checksums(read_options, 1);
  leveldb_iterator_t* iterator = leveldb_create_iterator(db, read_options);
  for (leveldb_iter_seek_to_first(iterator); leveldb_iter_valid(iterator); leveldb_iter_next(iterator)) {
    size_t key_length = 0;
    size_t value_length = 0;
    const char* key = leveldb_iter_key(iterator, &key_length);
    const char* value = leveldb_iter_value(iterator, &value_length);
    std::cout << "{\"phase\":\"post_compact\",\"key_hex\":\"" << hex(key, key_length)
              << "\",\"value_hex\":\"" << hex(value, value_length) << "\"}\n";
  }
  leveldb_iter_get_error(iterator, &error);
  require_no_error(error);
  leveldb_iter_destroy(iterator);
  leveldb_readoptions_destroy(read_options);

  leveldb_put(db, write_options, "k000", 4, "new", 3, &error);
  require_no_error(error);
  leveldb_delete(db, write_options, "k127", 4, &error);
  require_no_error(error);
  leveldb_put(db, write_options, "tail", 4, "tail", 4, &error);
  require_no_error(error);
  uint64_t log_size_after_tail = 0;
  for (const auto& entry : std::filesystem::directory_iterator(path)) {
    if (entry.is_regular_file() && entry.path().extension() == ".log") {
      const uint64_t size = entry.file_size();
      if (size > log_size_after_tail) log_size_after_tail = size;
    }
  }
  if (log_size_after_tail <= log_size_before_tail) {
    throw std::runtime_error("WAL tail did not grow");
  }
  std::cout << "{\"phase\":\"layout\",\"has_table\":true,\"initial_key_count\":"
            << kInitialKeyCount << ",\"log_size_before_tail\":"
            << log_size_before_tail << ",\"log_size_after_tail\":" << log_size_after_tail << "}\n";
  leveldb_writeoptions_destroy(write_options);
  leveldb_close(db);
  leveldb_options_destroy(options);
  if (filter_policy != nullptr) leveldb_filterpolicy_destroy(filter_policy);
}

void populate_orphan_sst(const std::string& path) {
  leveldb_options_t* options = leveldb_options_create();
  leveldb_options_set_create_if_missing(options, 1);
  leveldb_options_set_paranoid_checks(options, 1);
  leveldb_options_set_compression(options, leveldb_no_compression);
  char* error = nullptr;
  leveldb_t* db = leveldb_open(options, path.c_str(), &error);
  require_no_error(error);
  if (db == nullptr) throw std::runtime_error("leveldb_open returned null");
  leveldb_writeoptions_t* write_options = leveldb_writeoptions_create();
  leveldb_writeoptions_set_sync(write_options, 1);
  const std::string key = "orphan-only";
  const std::string value = "orphan-value";
  leveldb_put(db, write_options, key.data(), key.size(), value.data(), value.size(), &error);
  require_no_error(error);
  leveldb_compact_range(db, nullptr, 0, nullptr, 0);
  size_t table_count = 0;
  for (const auto& entry : std::filesystem::directory_iterator(path)) {
    if (entry.is_regular_file() && entry.path().extension() == ".ldb") ++table_count;
  }
  if (table_count != 1) throw std::runtime_error("orphan SST population did not produce exactly one table");
  std::cout << "{\"phase\":\"orphan_sst\",\"key_hex\":\"" << hex(key.data(), key.size())
            << "\",\"value_hex\":\"" << hex(value.data(), value.size())
            << "\",\"has_table\":true}\n";
  leveldb_writeoptions_destroy(write_options);
  leveldb_close(db);
  leveldb_options_destroy(options);
}

void scan(const std::string& path) {
  leveldb_options_t* options = leveldb_options_create();
  leveldb_options_set_create_if_missing(options, 0);
  leveldb_options_set_paranoid_checks(options, 1);
  leveldb_options_set_compression(options, leveldb_no_compression);
  char* error = nullptr;
  leveldb_t* db = leveldb_open(options, path.c_str(), &error);
  require_no_error(error);
  if (db == nullptr) throw std::runtime_error("leveldb_open returned null");
  leveldb_readoptions_t* read_options = leveldb_readoptions_create();
  leveldb_readoptions_set_verify_checksums(read_options, 1);
  leveldb_iterator_t* iterator = leveldb_create_iterator(db, read_options);
  for (leveldb_iter_seek_to_first(iterator); leveldb_iter_valid(iterator); leveldb_iter_next(iterator)) {
    size_t key_length = 0;
    size_t value_length = 0;
    const char* key = leveldb_iter_key(iterator, &key_length);
    const char* value = leveldb_iter_value(iterator, &value_length);
    std::cout << "{\"key_hex\":\"" << hex(key, key_length) << "\",\"value_hex\":\""
              << hex(value, value_length) << "\"}\n";
  }
  leveldb_iter_get_error(iterator, &error);
  require_no_error(error);
  leveldb_iter_destroy(iterator);
  leveldb_readoptions_destroy(read_options);
  leveldb_close(db);
  leveldb_options_destroy(options);
}

class CountingBloomFilterPolicy final : public leveldb::FilterPolicy {
 public:
  explicit CountingBloomFilterPolicy(int bits_per_key)
      : policy_(leveldb::NewBloomFilterPolicy(bits_per_key)) {}
  ~CountingBloomFilterPolicy() override { delete policy_; }

  const char* Name() const override { return policy_->Name(); }
  void CreateFilter(const leveldb::Slice* keys, int n, std::string* dst) const override {
    policy_->CreateFilter(keys, n, dst);
  }
  bool KeyMayMatch(const leveldb::Slice& key, const leveldb::Slice& filter) const override {
    key_may_match_calls_.fetch_add(1, std::memory_order_relaxed);
    return policy_->KeyMayMatch(key, filter);
  }
  uint64_t key_may_match_calls() const {
    return key_may_match_calls_.load(std::memory_order_relaxed);
  }

 private:
  const leveldb::FilterPolicy* policy_;
  mutable std::atomic<uint64_t> key_may_match_calls_{0};
};

void scan_filter(const std::string& path) {
  leveldb::Options options;
  options.create_if_missing = false;
  options.paranoid_checks = true;
  options.compression = leveldb::kNoCompression;
  CountingBloomFilterPolicy filter_policy(10);
  options.filter_policy = &filter_policy;

  leveldb::DB* raw_db = nullptr;
  leveldb::Status status = leveldb::DB::Open(options, path, &raw_db);
  if (!status.ok()) throw std::runtime_error(status.ToString());
  std::unique_ptr<leveldb::DB> db(raw_db);
  leveldb::ReadOptions read_options;
  read_options.verify_checksums = true;
  std::unique_ptr<leveldb::Iterator> iterator(db->NewIterator(read_options));
  for (iterator->SeekToFirst(); iterator->Valid(); iterator->Next()) {
    const leveldb::Slice key = iterator->key();
    const leveldb::Slice value = iterator->value();
    std::cout << "{\"key_hex\":\"" << hex(key.data(), key.size()) << "\",\"value_hex\":\""
              << hex(value.data(), value.size()) << "\"}\n";
  }
  status = iterator->status();
  if (!status.ok()) throw std::runtime_error(status.ToString());

  for (int i = 0; i < 128; ++i) {
    if (i == 127) continue;
    std::ostringstream key_stream;
    key_stream << "k" << std::setw(3) << std::setfill('0') << i;
    const std::string key = key_stream.str();
    const std::string expected = i == 0 ? "new" : "value-" + key + "-" + std::string(48, 'x');
    const uint64_t calls_before_get = filter_policy.key_may_match_calls();
    std::string value;
    status = db->Get(read_options, key, &value);
    if (!status.ok()) throw std::runtime_error("filtered point lookup failed for " + key + ": " + status.ToString());
    if (filter_policy.key_may_match_calls() <= calls_before_get) {
      throw std::runtime_error("native Bloom path was not exercised for key " + key);
    }
    if (value != expected) throw std::runtime_error("filtered point lookup returned the wrong value for " + key);
  }
  const std::string absent = "k050-absent";
  const uint64_t calls_before_absent = filter_policy.key_may_match_calls();
  std::string absent_value;
  status = db->Get(read_options, absent, &absent_value);
  if (status.ok()) throw std::runtime_error("filtered point lookup returned an absent key");
  if (!status.IsNotFound()) throw std::runtime_error("absent point lookup failed: " + status.ToString());
  if (filter_policy.key_may_match_calls() <= calls_before_absent) {
    throw std::runtime_error("native Bloom path was not exercised for the absent key");
  }

  const uint64_t filter_calls = filter_policy.key_may_match_calls();
  if (filter_calls < 128) throw std::runtime_error("native Bloom path was not exercised by every point lookup");
  std::cerr << "{\"phase\":\"filter_metrics\",\"key_may_match_calls\":" << filter_calls << "}\n";
}

}  // namespace

int main(int argc, char** argv) {
  try {
    if (argc == 6 && std::strcmp(argv[1], "populate") == 0) {
      const bool sync = std::strcmp(argv[4], "sync") == 0;
      const size_t write_buffer_size = static_cast<size_t>(std::strtoull(argv[5], nullptr, 10));
      populate(argv[2], std::atoi(argv[3]), sync, write_buffer_size);
      return 0;
    }
    if (argc == 3 && std::strcmp(argv[1], "populate-sst") == 0) {
      populate_sst_with_wal_tail(argv[2], false, false);
      return 0;
    }
    if (argc == 3 && std::strcmp(argv[1], "populate-sst-snappy") == 0) {
      populate_sst_with_wal_tail(argv[2], true, true);
      return 0;
    }
    if (argc == 3 && std::strcmp(argv[1], "populate-orphan-sst") == 0) {
      populate_orphan_sst(argv[2]);
      return 0;
    }
    if (argc == 3 && std::strcmp(argv[1], "scan") == 0) {
      scan(argv[2]);
      return 0;
    }
    if (argc == 3 && std::strcmp(argv[1], "scan-filter") == 0) {
      scan_filter(argv[2]);
      return 0;
    }
    if (argc == 3 && std::strcmp(argv[1], "populate-pause") == 0) {
      pause_after_sync_put(argv[2]);
      return 0;
    }
    if (argc == 3 && std::strcmp(argv[1], "repair-pause") == 0) {
      repair_then_pause(argv[2]);
      return 0;
    }
    std::cerr << "usage: leveldb_worker populate DB COUNT sync|async WRITE_BUFFER\n"
              << "       leveldb_worker populate-pause DB\n"
              << "       leveldb_worker populate-sst DB\n"
              << "       leveldb_worker populate-sst-snappy DB\n"
              << "       leveldb_worker populate-orphan-sst DB\n"
              << "       leveldb_worker repair-pause DB\n"
              << "       leveldb_worker scan DB\n"
              << "       leveldb_worker scan-filter DB\n";
    return 2;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
