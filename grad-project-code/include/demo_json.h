#pragma once

#include <cctype>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <sstream>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace demo {

struct JsonValue;
using JsonObject = std::map<std::string, JsonValue>;
using JsonArray = std::vector<JsonValue>;

struct JsonValue {
    using Storage = std::variant<std::nullptr_t, bool, std::int64_t, double, std::string, JsonObject, JsonArray>;

    Storage value;

    JsonValue() : value(nullptr) {}
    JsonValue(std::nullptr_t) : value(nullptr) {}
    JsonValue(bool v) : value(v) {}
    JsonValue(int v) : value(static_cast<std::int64_t>(v)) {}
    JsonValue(std::int64_t v) : value(v) {}
    JsonValue(double v) : value(v) {}
    JsonValue(std::string v) : value(std::move(v)) {}
    JsonValue(const char* v) : value(std::string(v ? v : "")) {}
    JsonValue(JsonObject v) : value(std::move(v)) {}
    JsonValue(JsonArray v) : value(std::move(v)) {}

    bool is_null() const { return std::holds_alternative<std::nullptr_t>(value); }
    bool is_bool() const { return std::holds_alternative<bool>(value); }
    bool is_int() const { return std::holds_alternative<std::int64_t>(value); }
    bool is_double() const { return std::holds_alternative<double>(value); }
    bool is_number() const { return is_int() || is_double(); }
    bool is_string() const { return std::holds_alternative<std::string>(value); }
    bool is_object() const { return std::holds_alternative<JsonObject>(value); }
    bool is_array() const { return std::holds_alternative<JsonArray>(value); }

    bool as_bool(bool fallback = false) const {
        return is_bool() ? std::get<bool>(value) : fallback;
    }

    std::int64_t as_int(std::int64_t fallback = 0) const {
        if (is_int()) return std::get<std::int64_t>(value);
        if (is_double()) return static_cast<std::int64_t>(std::get<double>(value));
        return fallback;
    }

    double as_double(double fallback = 0.0) const {
        if (is_double()) return std::get<double>(value);
        if (is_int()) return static_cast<double>(std::get<std::int64_t>(value));
        return fallback;
    }

    const std::string& as_string() const {
        static const std::string kEmpty;
        return is_string() ? std::get<std::string>(value) : kEmpty;
    }

    const JsonObject& as_object() const {
        static const JsonObject kEmpty;
        return is_object() ? std::get<JsonObject>(value) : kEmpty;
    }

    const JsonArray& as_array() const {
        static const JsonArray kEmpty;
        return is_array() ? std::get<JsonArray>(value) : kEmpty;
    }

    JsonObject& as_object() {
        if (!is_object()) {
            value = JsonObject{};
        }
        return std::get<JsonObject>(value);
    }

    JsonArray& as_array() {
        if (!is_array()) {
            value = JsonArray{};
        }
        return std::get<JsonArray>(value);
    }

    const JsonValue* get(const std::string& key) const {
        if (!is_object()) {
            return nullptr;
        }
        const auto& object = std::get<JsonObject>(value);
        auto it = object.find(key);
        return it == object.end() ? nullptr : &it->second;
    }
};

inline std::string escape_json_string(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 8U);
    for (unsigned char ch : value) {
        switch (ch) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (ch < 0x20U) {
                char buffer[7];
                std::snprintf(buffer, sizeof(buffer), "\\u%04x", static_cast<unsigned int>(ch));
                out += buffer;
            } else {
                out.push_back(static_cast<char>(ch));
            }
            break;
        }
    }
    return out;
}

inline std::string stringify(const JsonValue& value);

namespace detail {

class JsonParser {
public:
    explicit JsonParser(const std::string& input) : input_(input) {}

    bool parse(JsonValue& out, std::string& error) {
        skip_ws();
        if (!parse_value(out, error)) {
            return false;
        }
        skip_ws();
        if (pos_ != input_.size()) {
            error = "Unexpected trailing data";
            return false;
        }
        return true;
    }

private:
    const std::string& input_;
    size_t pos_ = 0;

    void skip_ws() {
        while (pos_ < input_.size() &&
               std::isspace(static_cast<unsigned char>(input_[pos_])) != 0) {
            ++pos_;
        }
    }

    bool parse_value(JsonValue& out, std::string& error) {
        skip_ws();
        if (pos_ >= input_.size()) {
            error = "Unexpected end of input";
            return false;
        }

        const char ch = input_[pos_];
        if (ch == '{') return parse_object(out, error);
        if (ch == '[') return parse_array(out, error);
        if (ch == '"') {
            std::string value;
            if (!parse_string(value, error)) {
                return false;
            }
            out = JsonValue(std::move(value));
            return true;
        }
        if (ch == 't' && match("true")) {
            out = JsonValue(true);
            return true;
        }
        if (ch == 'f' && match("false")) {
            out = JsonValue(false);
            return true;
        }
        if (ch == 'n' && match("null")) {
            out = JsonValue(nullptr);
            return true;
        }
        if (ch == '-' || std::isdigit(static_cast<unsigned char>(ch)) != 0) {
            return parse_number(out, error);
        }

        error = "Unexpected token";
        return false;
    }

    bool parse_object(JsonValue& out, std::string& error) {
        JsonObject object;
        ++pos_; // {
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == '}') {
            ++pos_;
            out = JsonValue(std::move(object));
            return true;
        }

        while (pos_ < input_.size()) {
            std::string key;
            if (!parse_string(key, error)) {
                return false;
            }
            skip_ws();
            if (pos_ >= input_.size() || input_[pos_] != ':') {
                error = "Expected ':' after object key";
                return false;
            }
            ++pos_;

            JsonValue value;
            if (!parse_value(value, error)) {
                return false;
            }
            object.emplace(std::move(key), std::move(value));

            skip_ws();
            if (pos_ >= input_.size()) {
                error = "Unterminated object";
                return false;
            }
            if (input_[pos_] == '}') {
                ++pos_;
                out = JsonValue(std::move(object));
                return true;
            }
            if (input_[pos_] != ',') {
                error = "Expected ',' between object entries";
                return false;
            }
            ++pos_;
            skip_ws();
        }

        error = "Unterminated object";
        return false;
    }

    bool parse_array(JsonValue& out, std::string& error) {
        JsonArray array;
        ++pos_; // [
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == ']') {
            ++pos_;
            out = JsonValue(std::move(array));
            return true;
        }

        while (pos_ < input_.size()) {
            JsonValue item;
            if (!parse_value(item, error)) {
                return false;
            }
            array.push_back(std::move(item));

            skip_ws();
            if (pos_ >= input_.size()) {
                error = "Unterminated array";
                return false;
            }
            if (input_[pos_] == ']') {
                ++pos_;
                out = JsonValue(std::move(array));
                return true;
            }
            if (input_[pos_] != ',') {
                error = "Expected ',' between array entries";
                return false;
            }
            ++pos_;
            skip_ws();
        }

        error = "Unterminated array";
        return false;
    }

    bool parse_string(std::string& out, std::string& error) {
        if (pos_ >= input_.size() || input_[pos_] != '"') {
            error = "Expected string";
            return false;
        }
        ++pos_;
        out.clear();

        while (pos_ < input_.size()) {
            const char ch = input_[pos_++];
            if (ch == '"') {
                return true;
            }
            if (ch != '\\') {
                out.push_back(ch);
                continue;
            }
            if (pos_ >= input_.size()) {
                error = "Invalid escape sequence";
                return false;
            }

            const char esc = input_[pos_++];
            switch (esc) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                if (pos_ + 4U > input_.size()) {
                    error = "Invalid unicode escape";
                    return false;
                }
                unsigned int code = 0;
                for (size_t i = 0; i < 4U; ++i) {
                    const char hex = input_[pos_++];
                    code <<= 4U;
                    if (hex >= '0' && hex <= '9') code |= static_cast<unsigned int>(hex - '0');
                    else if (hex >= 'a' && hex <= 'f') code |= static_cast<unsigned int>(10 + hex - 'a');
                    else if (hex >= 'A' && hex <= 'F') code |= static_cast<unsigned int>(10 + hex - 'A');
                    else {
                        error = "Invalid unicode escape";
                        return false;
                    }
                }
                if (code <= 0x7fU) {
                    out.push_back(static_cast<char>(code));
                } else {
                    out.push_back('?');
                }
                break;
            }
            default:
                error = "Unsupported escape sequence";
                return false;
            }
        }

        error = "Unterminated string";
        return false;
    }

    bool parse_number(JsonValue& out, std::string& error) {
        const size_t start = pos_;
        if (input_[pos_] == '-') {
            ++pos_;
        }
        while (pos_ < input_.size() &&
               std::isdigit(static_cast<unsigned char>(input_[pos_])) != 0) {
            ++pos_;
        }

        bool is_double = false;
        if (pos_ < input_.size() && input_[pos_] == '.') {
            is_double = true;
            ++pos_;
            while (pos_ < input_.size() &&
                   std::isdigit(static_cast<unsigned char>(input_[pos_])) != 0) {
                ++pos_;
            }
        }

        if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
            is_double = true;
            ++pos_;
            if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) {
                ++pos_;
            }
            while (pos_ < input_.size() &&
                   std::isdigit(static_cast<unsigned char>(input_[pos_])) != 0) {
                ++pos_;
            }
        }

        const std::string number = input_.substr(start, pos_ - start);
        char* end = nullptr;
        if (is_double) {
            out = JsonValue(std::strtod(number.c_str(), &end));
        } else {
            out = JsonValue(static_cast<std::int64_t>(std::strtoll(number.c_str(), &end, 10)));
        }
        if (!end || *end != '\0') {
            error = "Invalid numeric literal";
            return false;
        }
        return true;
    }

    bool match(const char* literal) {
        const size_t literal_len = std::char_traits<char>::length(literal);
        if (input_.compare(pos_, literal_len, literal) != 0) {
            return false;
        }
        pos_ += literal_len;
        return true;
    }
};

} // namespace detail

inline bool parse(const std::string& input, JsonValue& out, std::string& error) {
    detail::JsonParser parser(input);
    return parser.parse(out, error);
}

inline std::string stringify(const JsonValue& value) {
    if (value.is_null()) return "null";
    if (value.is_bool()) return value.as_bool() ? "true" : "false";
    if (value.is_int()) return std::to_string(value.as_int());
    if (value.is_double()) {
        std::ostringstream oss;
        oss << value.as_double();
        return oss.str();
    }
    if (value.is_string()) return "\"" + escape_json_string(value.as_string()) + "\"";
    if (value.is_array()) {
        std::ostringstream oss;
        oss << "[";
        bool first = true;
        for (const auto& item : value.as_array()) {
            if (!first) oss << ",";
            first = false;
            oss << stringify(item);
        }
        oss << "]";
        return oss.str();
    }

    std::ostringstream oss;
    oss << "{";
    bool first = true;
    for (const auto& [key, item] : value.as_object()) {
        if (!first) oss << ",";
        first = false;
        oss << "\"" << escape_json_string(key) << "\":" << stringify(item);
    }
    oss << "}";
    return oss.str();
}

} // namespace demo
