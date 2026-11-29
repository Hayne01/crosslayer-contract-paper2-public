#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

#include <fcntl.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

void write_file(const fs::path& path, const std::string& contents) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  require(output.good(), "open " + path.string());
  output.write(contents.data(), static_cast<std::streamsize>(contents.size()));
  require(output.good(), "write " + path.string());
  output.close();
  require(output.good(), "close " + path.string());
}

void sync_file(const fs::path& path) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  require(fd >= 0, "open for sync " + path.string());
  const int result = ::fsync(fd);
  const int saved_errno = errno;
  ::close(fd);
  require(result == 0, "fsync " + path.string() + ": " + std::to_string(saved_errno));
}

void sync_directory(const fs::path& path) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  require(fd >= 0, "open directory for sync " + path.string());
  const int result = ::fsync(fd);
  const int saved_errno = errno;
  ::close(fd);
  require(result == 0, "fsync directory " + path.string() + ": " + std::to_string(saved_errno));
}

void wait_for_continue(const std::string& marker) {
  std::cout << marker << std::endl;
  std::string line;
  require(static_cast<bool>(std::getline(std::cin, line)), "stdin closed at " + marker);
  require(line == "continue", "unexpected stdin at " + marker);
}

}  // namespace

int main(int argc, char** argv) {
  try {
    require(argc == 2, "usage: qwen-new-namespace_worker DB");
    const fs::path root = argv[1];
    fs::create_directories(root);
    const fs::path manifest1 = root / "MANIFEST-000001";
    const fs::path manifest2 = root / "MANIFEST-000002";
    const fs::path current1 = root / "CURRENT.000001";
    const fs::path current2 = root / "CURRENT.000002";

    write_file(manifest1, "manifest-one\n");
    write_file(manifest2, "manifest-two\n");
    write_file(current1, "MANIFEST-000001\n");
    write_file(current2, "MANIFEST-000002\n");
    for (const fs::path& path : {manifest1, manifest2, current1, current2}) sync_file(path);
    sync_directory(root);

    fs::rename(current1, root / "CURRENT");
    sync_directory(root);
    wait_for_continue("BASELINE_READY");

    fs::rename(current2, root / "CURRENT");
    wait_for_continue("SECOND_RENAME_RETURNED");

    fs::remove(manifest1);
    wait_for_continue("UNLINK_RETURNED");

    std::cout << "CRASH_READY" << std::endl;
    for (;;) std::this_thread::sleep_for(std::chrono::seconds(60));
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
