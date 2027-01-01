#pragma once

#include <cstddef>
#include <cstdint>
#include <new>
#include <string>
#include <vector>

void secure_random(uint8_t* data, size_t size);
bool secure_random_self_check();
void secure_wipe(void* data, size_t size);
void secure_scrub_stack();
void secure_harden_process();
void* secure_alloc(size_t size);
void secure_free(void* pointer, size_t size);
bool secure_memory_locked();
bool append_private_file(const std::string& path_utf8, const char* content, size_t size, std::string& error);
bool create_private_file(const std::string& path_utf8, const char* content, size_t size, std::string& error);
bool create_private_directory(const std::string& path_utf8, bool must_be_new, std::string& error);
#if defined(_WIN32)
void* open_private_directory(const std::string& path_utf8, bool must_be_new, std::string& error);
bool is_private_file_handle(void* file);
#else
bool is_private_file_handle(int file, uint64_t* size = nullptr);
bool create_private_file_at(int directory, const std::string& name, const char* content, size_t size, std::string& error);
#endif

template <typename String>
bool append_private_file(const std::string& path_utf8, const String& content, std::string& error)
{
    return append_private_file(path_utf8, content.data(), content.size(), error);
}

template <typename T>
class SecureAllocator {
public:
    using value_type = T;

    SecureAllocator() noexcept = default;

    template <typename U>
    SecureAllocator(const SecureAllocator<U>&) noexcept
    {
    }

    T* allocate(size_t count)
    {
        if (count > static_cast<size_t>(-1) / sizeof(T)) {
            throw std::bad_array_new_length();
        }
        void* pointer = secure_alloc(count * sizeof(T));
        if (pointer == nullptr) {
            throw std::bad_alloc();
        }
        return static_cast<T*>(pointer);
    }

    void deallocate(T* pointer, size_t count) noexcept
    {
        secure_free(pointer, count * sizeof(T));
    }
};

template <typename T, typename U>
bool operator==(const SecureAllocator<T>&, const SecureAllocator<U>&) noexcept
{
    return true;
}

template <typename T, typename U>
bool operator!=(const SecureAllocator<T>&, const SecureAllocator<U>&) noexcept
{
    return false;
}

using SecureBytes = std::vector<uint8_t, SecureAllocator<uint8_t>>;
using SecureString = std::basic_string<char, std::char_traits<char>, SecureAllocator<char>>;

template <typename String>
void secure_clear(String& text)
{
    text.resize(text.capacity());
    secure_wipe(text.data(), text.size() * sizeof(typename String::value_type));
    text.clear();
}

template <typename String>
class WipeGuard {
public:
    explicit WipeGuard(String& text) : text_(text) {}
    ~WipeGuard() { secure_clear(text_); }
    WipeGuard(const WipeGuard&) = delete;
    WipeGuard& operator=(const WipeGuard&) = delete;

private:
    String& text_;
};
