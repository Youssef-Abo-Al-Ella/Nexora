#include<string>
#include<array>
#include<vector>
#include <utils.h>

std::string to_hex(const std::array<char, 32>& a)
{
    static const char* hex = "0123456789abcdef";
    std::string out; out.reserve(a.size() * 2);
    for (unsigned char c : a) {
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 0xF]);
    }
    return out;
}

std::string to_hex(const std::array<char, 64>& a)
{
    static const char* hex = "0123456789abcdef";
    std::string out; out.reserve(a.size() * 2);
    for (unsigned char c : a) {
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 0xF]);
    }
    return out;
}

bool from_hex(const std::string& hex, std::vector<char>& out)
{
    if (hex.size() % 2 != 0) return false;
    size_t n = hex.size() / 2;
    out.resize(n);
    for (size_t i = 0; i < n; i++)
    {
        unsigned int value;
        if (sscanf(hex.substr(2 * i, 2).c_str(), "%02x", &value) != 1)
            return false;
        out[i] = (unsigned char)value;
    }
    return true;
}

void to_char_array32(const lt::dht::public_key pk, std::array<char, 32>& out)
{
    std::copy(pk.bytes.begin(), pk.bytes.end(), out.begin());
}

std::string parser(const std::string& start_mark, const std::string& s, const std::string &end_mark)
{
    auto start_pos = s.find(start_mark);
    if (start_pos == std::string::npos) return "";
    auto index = start_pos + start_mark.size();
    auto end_pos = s.find(end_mark, index);
    if (end_pos == std::string::npos) return s.substr(index);
    return s.substr(index, end_pos - index);
}
