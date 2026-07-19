#pragma once

#include<string>
#include<array>
#include<vector>
#include <libtorrent/kademlia/ed25519.hpp>

std::string to_hex(const std::array<char, 32>& a);
std::string to_hex(const std::array<char, 64>& a);
bool from_hex(const std::string& hex, std::vector<char>& out);
void to_char_array32(const lt::dht::public_key, std::array<char, 32> &out);
std::string parser(const std::string &start_mark,const std::string &s,const std::string &end_mark = "|");