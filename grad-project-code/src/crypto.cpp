#include <crypto.h>
#include<ADS.h>
#include<log.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/ec.h>
#include <sstream>
#include <algorithm>
#include <fstream>
#include <iostream>
#include <cstring>
#include <cctype>
#include <cstdio>
#include <chrono>
#include <iomanip>
#include<string>

RSA_wrapper::RSA_wrapper()  {
}

RSA_wrapper::~RSA_wrapper() {
    if (pub_key) EVP_PKEY_free(pub_key);
    if (priv_key) EVP_PKEY_free(priv_key);
}

void RSA_wrapper::generate_rsa_key(int bits) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!ctx) {
#ifndef NDEBUG
        LogFile::getInstance().write("can't make a gen openssl object", "RSA::generate_rsa_key", LDEBUG);
#endif // !NDEBUG
    }

    if (EVP_PKEY_keygen_init(ctx) <= 0){
#ifndef NDEBUG
        LogFile::getInstance().write("can't make a init openssl object", "RSA::generate_rsa_key", LDEBUG);
#endif // !NDEBUG
    }

    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0){
#ifndef NDEBUG
        LogFile::getInstance().write("can't make a gen openssl key", "RSA::generate_rsa_key", LDEBUG);
#endif // !NDEBUG
    }

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0){
#ifndef NDEBUG
        LogFile::getInstance().write("can't make a gen openssl object", "RSA::generate_rsa_key", LDEBUG);
#endif // !NDEBUG
    }

    EVP_PKEY_CTX_free(ctx);

    priv_key = pkey;
    // extract public half
    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(bio, priv_key);
    pub_key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
}


std::string RSA_wrapper::pem_encode_key(EVP_PKEY* key, bool is_public) {
    BIO* bio = BIO_new(BIO_s_mem());
    if (is_public) PEM_write_bio_PUBKEY(bio, key);
    else            PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL);

    char* data;
    long len = BIO_get_mem_data(bio, &data);
    std::string out(data, len);
    BIO_free(bio);
    return out;
}

EVP_PKEY* RSA_wrapper::pem_decode_key(const std::string& pem_data, bool is_public) {
    BIO* bio = BIO_new_mem_buf(pem_data.data(), pem_data.size());
    EVP_PKEY* key = is_public ?
        PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL) :
        PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return key;
}

std::string RSA_wrapper::encrypt(EVP_PKEY* pubkey, const std::string& plaintext) {
    if (!pubkey) return "";

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pubkey, NULL);
    if (!ctx) return "";
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);

    size_t outlen;
    // First determine buffer size
    EVP_PKEY_encrypt(ctx, NULL, &outlen,
        (const unsigned char*)plaintext.data(), plaintext.size());

    std::string out;
    out.resize(outlen);

    // Actual encryption
    EVP_PKEY_encrypt(ctx, (unsigned char*)out.data(), &outlen,
        (const unsigned char*)plaintext.data(), plaintext.size());
    EVP_PKEY_CTX_free(ctx);

    out.resize(outlen);
    return out;
}

std::string RSA_wrapper::decrypt(const std::string& ciphertext) {
    if (!priv_key) return "";

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv_key, NULL);
    if (!ctx) return "";
    EVP_PKEY_decrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);

    size_t outlen = 0;
    EVP_PKEY_decrypt(ctx, NULL, &outlen,
        (const unsigned char*)ciphertext.data(), ciphertext.size());

    std::string out;
    out.resize(outlen);
    EVP_PKEY_decrypt(ctx,
        (unsigned char*)out.data(), &outlen,
        (const unsigned char*)ciphertext.data(), ciphertext.size());
    EVP_PKEY_CTX_free(ctx);

    out.resize(outlen);
    return out;
}

std::string RSA_wrapper::sign(const std::string& message) {
    if (!priv_key) return "";
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (!mdctx){
#ifndef NDEBUG
        LogFile::getInstance().write("can't make a gen openssl object", "RSA::sign", LDEBUG);
#endif // !NDEBUG
    }

    if (EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL, priv_key) <= 0){
#ifndef NDEBUG
        LogFile::getInstance().write("can't make a gen openssl object", "RSA::sign", LDEBUG);
#endif // !NDEBUG
    }

    EVP_DigestSignUpdate(mdctx, message.data(), message.size());

    size_t siglen;
    EVP_DigestSignFinal(mdctx, NULL, &siglen);

    std::string sig;
    sig.resize(siglen);
    EVP_DigestSignFinal(mdctx, (unsigned char*)sig.data(), &siglen);
    EVP_MD_CTX_free(mdctx);

    return sig;
}



//------------------------------------------------------------------------------------------------------------------------//

// simple sha256 hash
std::string sha256::hash(const std::string& data) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char*)data.data(), data.size(), hash);

    std::ostringstream oss;
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
    return oss.str();
}

// keyed sha256 (HMAC-like)
std::string sha256::hash(const std::string& data, const std::string& AES_key) {
    unsigned int len = 0;
    unsigned char digest[EVP_MAX_MD_SIZE];
    HMAC(EVP_sha256(),
        AES_key.data(), AES_key.size(),
        (unsigned char*)data.data(), data.size(),
        digest, &len);

    std::ostringstream oss;
    for (unsigned int i = 0; i < len; i++)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)digest[i];
    return oss.str();
}

// simple verify helpers
bool sha256::verify(const std::string& data, const std::string& expectedHash) {
    return hash(data) == expectedHash;
}

bool sha256::verify(const std::string& data, const std::string& hashValue, const std::string& AES_key) {
    return hash(data, AES_key) == hashValue;
}
//----------------------------------------------------------------------------------------------------//

AES_wrapper::AES_wrapper() {
}

AES_wrapper::~AES_wrapper() {
    if (k) 
        EVP_PKEY_free(k);
}

void AES_wrapper::set(const std::string& keyStr) {
    // Expect 32 bytes (256 bits) for AES-256
    if (keyStr.size() != 32) return;

    if (k) EVP_PKEY_free(k);
    // Store raw key as an EVP_PKEY for convenience
    k = EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, NULL,
        (const unsigned char*)keyStr.data(), keyStr.size());
}

void AES_wrapper::set(EVP_PKEY* key) {
    if (k) EVP_PKEY_free(k);
    k = key;
}

std::string AES_wrapper::get_key_string() {
    if (!k) return "";
    unsigned char raw[EVP_MAX_KEY_LENGTH];
    size_t keylen = sizeof(raw);
    EVP_PKEY_get_raw_private_key(k, raw, &keylen);

    std::string out;
    for (size_t i = 0; i < keylen; i++) {
        char buf[3];
        sprintf(buf, "%02x", raw[i]);
        out += buf;
    }
    return out;
}

std::string AES_wrapper::encrypt(const std::string& plaintext) {
    if (!k) 
        return "";

    // Get raw AES key
    unsigned char key[32];
    size_t keylen = 32;
    EVP_PKEY_get_raw_private_key(k, key, &keylen);

    // Generate a random IV (16 bytes for AES)  
    unsigned char iv[16];
    if (RAND_bytes(iv, sizeof(iv)) != 1) {
#ifndef NDEBUG
        LogFile::getInstance().write("can't gen a random IV 16 bytes", "AES::encrypt", LDEBUG);
#endif // !NDEBUG
    }

    // Create and init context
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
#ifndef NDEBUG
        LogFile::getInstance().write("can't Create and init context", "AES::encrypt", LDEBUG);
#endif // !NDEBUG
    }

    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key, iv)){
#ifndef NDEBUG
        LogFile::getInstance().write("can't init AES object", "AES::encrypt", LDEBUG);
#endif // !NDEBUG
    }

    std::string ciphertext;
    ciphertext.resize(plaintext.size() + EVP_CIPHER_block_size(EVP_aes_256_ctr()));

    int len;
    int ciphertext_len = 0;

    // Encrypt
    EVP_EncryptUpdate(ctx,
        (unsigned char*)ciphertext.data(), &len,
        (unsigned char*)plaintext.data(), plaintext.size());
    ciphertext_len += len;

    // Finalize (padding)  
    EVP_EncryptFinal_ex(ctx,
        (unsigned char*)ciphertext.data() + ciphertext_len, &len);
    ciphertext_len += len;

    EVP_CIPHER_CTX_free(ctx);

    // Prepend IV so decrypt knows it
    std::string out((char*)iv, sizeof(iv));
    out += ciphertext.substr(0, ciphertext_len);
    return out;
}

std::string AES_wrapper::decrypt(const std::string& ciphertext) {
    if (!k) 
        return "";

    // Ciphertext must include IV first
    if (ciphertext.size() < 16) return "";

    // Extract IV from start
    unsigned char iv[16];
    memcpy(iv, ciphertext.data(), sizeof(iv));
    std::string body = ciphertext.substr(sizeof(iv));

    // Retrieve raw key
    unsigned char key[32];
    size_t keylen = 32;
    EVP_PKEY_get_raw_private_key(k, key, &keylen);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
#ifndef NDEBUG
        LogFile::getInstance().write("can't Create and init context", "AES::decrypt", LDEBUG);
#endif // !NDEBUG
    }

    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key, iv)){
#ifndef NDEBUG
        LogFile::getInstance().write("can't  init AES object", "AES::decrypt", LDEBUG);
#endif // !NDEBUG
    }

    std::string plaintext;
    plaintext.resize(body.size());

    int len;
    int plaintext_len = 0;
    EVP_DecryptUpdate(ctx,
        (unsigned char*)plaintext.data(), &len,
        (unsigned char*)body.data(), body.size());
    plaintext_len += len;

    EVP_DecryptFinal_ex(ctx,
        (unsigned char*)plaintext.data() + plaintext_len, &len);
    plaintext_len += len;

    EVP_CIPHER_CTX_free(ctx);

    plaintext.resize(plaintext_len);
    return plaintext;
}

bool AES_wrapper::generate_key() {
    // AES-256 requires a 32-byte key
    unsigned char keyBytes[32];

    // Generate 32 secure random bytes
    if (RAND_bytes(keyBytes, sizeof(keyBytes)) != 1) {
        // generation failed
        return false;
    }

    // Wrap the raw key into an EVP_PKEY for convenience
    if (k) {
        EVP_PKEY_free(k);
        k = nullptr;
    }

    // Use the HMAC raw key type to hold raw 32 bytes  
    // (EVP_PKEY_HMAC can store arbitrary raw bytes)
    k = EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, NULL,
        keyBytes, sizeof(keyBytes));
    if (!k) {
        return false;
    }

    return true;
}

namespace {
std::string build_length_prefixed_field(const std::string& value) {
    return std::to_string(value.size()) + ":" + value;
}

bool consume_length_prefixed_field(const std::string& input,
                                   size_t& pos,
                                   std::string& out) {
    const size_t colon = input.find(':', pos);
    if (colon == std::string::npos) {
        return false;
    }

    const size_t field_len = static_cast<size_t>(std::stoull(input.substr(pos, colon - pos)));
    pos = colon + 1;
    if (pos + field_len > input.size()) {
        return false;
    }

    out.assign(input.data() + pos, field_len);
    pos += field_len;
    return true;
}
}

PQIdentity::PQIdentity() = default;

PQIdentity::~PQIdentity() {
    if (signature_keypair) {
        EVP_PKEY_free(signature_keypair);
        signature_keypair = nullptr;
    }
    if (kem_keypair) {
        EVP_PKEY_free(kem_keypair);
        kem_keypair = nullptr;
    }
}

EVP_PKEY* PQIdentity::generate_keypair(const char* algorithm_name) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, algorithm_name, nullptr);
    if (!ctx) {
        return nullptr;
    }

    EVP_PKEY* key = nullptr;
    if (EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_generate(ctx, &key) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return nullptr;
    }

    EVP_PKEY_CTX_free(ctx);
    return key;
}

std::string PQIdentity::pem_encode_key(EVP_PKEY* key, bool is_public) {
    if (!key) {
        return {};
    }

    BIO* bio = BIO_new(BIO_s_mem());
    if (!bio) {
        return {};
    }

    int ok = 0;
    if (is_public) {
        ok = PEM_write_bio_PUBKEY(bio, key);
    } else {
        ok = PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr);
    }

    if (ok != 1) {
        BIO_free(bio);
        return {};
    }

    char* data = nullptr;
    const long len = BIO_get_mem_data(bio, &data);
    std::string out;
    if (len > 0 && data) {
        out.assign(data, static_cast<size_t>(len));
    }
    BIO_free(bio);
    return out;
}

EVP_PKEY* PQIdentity::pem_decode_public_key(const std::string& pem_data) {
    BIO* bio = BIO_new_mem_buf(pem_data.data(), static_cast<int>(pem_data.size()));
    if (!bio) {
        return nullptr;
    }

    EVP_PKEY* key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    return key;
}

EVP_PKEY* PQIdentity::pem_decode_private_key(const std::string& pem_data) {
    BIO* bio = BIO_new_mem_buf(pem_data.data(), static_cast<int>(pem_data.size()));
    if (!bio) {
        return nullptr;
    }

    EVP_PKEY* key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    return key;
}

std::string PQIdentity::encode_bundle_field(const std::string& value) {
    return build_length_prefixed_field(value);
}

bool PQIdentity::generate() {
    if (signature_keypair) {
        EVP_PKEY_free(signature_keypair);
        signature_keypair = nullptr;
    }
    if (kem_keypair) {
        EVP_PKEY_free(kem_keypair);
        kem_keypair = nullptr;
    }

    signature_keypair = generate_keypair(SIGNATURE_ALGORITHM);
    kem_keypair = generate_keypair(KEM_ALGORITHM);
    return signature_keypair != nullptr && kem_keypair != nullptr;
}

bool PQIdentity::is_initialized() const {
    return signature_keypair != nullptr && kem_keypair != nullptr;
}

std::string PQIdentity::serialize_public_bundle() const {
    if (!is_initialized()) {
        return {};
    }

    const std::string signature_public_pem = pem_encode_key(signature_keypair, true);
    const std::string kem_public_pem = pem_encode_key(kem_keypair, true);
    if (signature_public_pem.empty() || kem_public_pem.empty()) {
        return {};
    }

    return build_public_bundle(signature_public_pem, kem_public_pem);
}

std::string PQIdentity::serialize_private_bundle() const {
    if (!is_initialized()) {
        return {};
    }

    const std::string signature_private_pem = pem_encode_key(signature_keypair, false);
    const std::string kem_private_pem = pem_encode_key(kem_keypair, false);
    if (signature_private_pem.empty() || kem_private_pem.empty()) {
        return {};
    }

    return build_private_bundle(signature_private_pem, kem_private_pem);
}

bool PQIdentity::load_private_bundle(const std::string& bundle) {
    std::string signature_alg;
    std::string kem_alg;
    std::string signature_private_pem;
    std::string kem_private_pem;
    if (!parse_private_bundle(
            bundle,
            signature_alg,
            kem_alg,
            signature_private_pem,
            kem_private_pem)) {
        return false;
    }

    if (signature_alg != SIGNATURE_ALGORITHM || kem_alg != KEM_ALGORITHM) {
        return false;
    }

    EVP_PKEY* new_signature = pem_decode_private_key(signature_private_pem);
    EVP_PKEY* new_kem = pem_decode_private_key(kem_private_pem);
    if (!new_signature || !new_kem) {
        if (new_signature) EVP_PKEY_free(new_signature);
        if (new_kem) EVP_PKEY_free(new_kem);
        return false;
    }

    if (signature_keypair) {
        EVP_PKEY_free(signature_keypair);
    }
    if (kem_keypair) {
        EVP_PKEY_free(kem_keypair);
    }
    signature_keypair = new_signature;
    kem_keypair = new_kem;
    return true;
}

std::string PQIdentity::build_public_bundle(
    const std::string& signature_public_pem,
    const std::string& kem_public_pem) {
    if (signature_public_pem.empty() || kem_public_pem.empty()) {
        return {};
    }

    std::string bundle = "PQB1|";
    bundle += encode_bundle_field(SIGNATURE_ALGORITHM);
    bundle += encode_bundle_field(KEM_ALGORITHM);
    bundle += encode_bundle_field(signature_public_pem);
    bundle += encode_bundle_field(kem_public_pem);
    return bundle;
}

std::string PQIdentity::build_private_bundle(
    const std::string& signature_private_pem,
    const std::string& kem_private_pem) {
    if (signature_private_pem.empty() || kem_private_pem.empty()) {
        return {};
    }

    std::string bundle = "PQX1|";
    bundle += encode_bundle_field(SIGNATURE_ALGORITHM);
    bundle += encode_bundle_field(KEM_ALGORITHM);
    bundle += encode_bundle_field(signature_private_pem);
    bundle += encode_bundle_field(kem_private_pem);
    return bundle;
}

bool PQIdentity::parse_public_bundle(const std::string& bundle,
                                     std::string& signature_alg,
                                     std::string& kem_alg,
                                     std::string& signature_public_pem,
                                     std::string& kem_public_pem) {
    if (bundle.rfind("PQB1|", 0) != 0) {
        return false;
    }

    size_t pos = 5;
    return consume_length_prefixed_field(bundle, pos, signature_alg)
        && consume_length_prefixed_field(bundle, pos, kem_alg)
        && consume_length_prefixed_field(bundle, pos, signature_public_pem)
        && consume_length_prefixed_field(bundle, pos, kem_public_pem)
        && pos == bundle.size();
}

bool PQIdentity::parse_private_bundle(const std::string& bundle,
                                      std::string& signature_alg,
                                      std::string& kem_alg,
                                      std::string& signature_private_pem,
                                      std::string& kem_private_pem) {
    if (bundle.rfind("PQX1|", 0) != 0) {
        return false;
    }

    size_t pos = 5;
    return consume_length_prefixed_field(bundle, pos, signature_alg)
        && consume_length_prefixed_field(bundle, pos, kem_alg)
        && consume_length_prefixed_field(bundle, pos, signature_private_pem)
        && consume_length_prefixed_field(bundle, pos, kem_private_pem)
        && pos == bundle.size();
}

bool PQIdentity::bundle_to_public_keys(const std::string& bundle,
                                       EVP_PKEY*& signature_public_key,
                                       EVP_PKEY*& kem_public_key) {
    signature_public_key = nullptr;
    kem_public_key = nullptr;

    std::string signature_alg;
    std::string kem_alg;
    std::string signature_public_pem;
    std::string kem_public_pem;
    if (!parse_public_bundle(bundle, signature_alg, kem_alg, signature_public_pem, kem_public_pem)) {
        return false;
    }

    signature_public_key = pem_decode_public_key(signature_public_pem);
    kem_public_key = pem_decode_public_key(kem_public_pem);
    if (!signature_public_key || !kem_public_key) {
        if (signature_public_key) EVP_PKEY_free(signature_public_key);
        if (kem_public_key) EVP_PKEY_free(kem_public_key);
        signature_public_key = nullptr;
        kem_public_key = nullptr;
        return false;
    }
    return true;
}

std::string PQIdentity::bundle_hash(const std::string& bundle) {
    return sha256::hash(bundle);
}

std::string PQIdentity::sign_message(const std::string& message) const {
    if (!signature_keypair) {
        return {};
    }

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, signature_keypair, nullptr);
    EVP_SIGNATURE* algorithm = EVP_SIGNATURE_fetch(nullptr, SIGNATURE_ALGORITHM, nullptr);
    if (!ctx || !algorithm) {
        if (ctx) EVP_PKEY_CTX_free(ctx);
        if (algorithm) EVP_SIGNATURE_free(algorithm);
        return {};
    }

    size_t sig_len = 0;
    if (EVP_PKEY_sign_message_init(ctx, algorithm, nullptr) != 1
        || EVP_PKEY_sign(ctx, nullptr, &sig_len,
                         reinterpret_cast<const unsigned char*>(message.data()),
                         message.size()) != 1) {
        EVP_SIGNATURE_free(algorithm);
        EVP_PKEY_CTX_free(ctx);
        return {};
    }

    std::string signature(sig_len, '\0');
    if (EVP_PKEY_sign(ctx,
                      reinterpret_cast<unsigned char*>(signature.data()), &sig_len,
                      reinterpret_cast<const unsigned char*>(message.data()),
                      message.size()) != 1) {
        EVP_SIGNATURE_free(algorithm);
        EVP_PKEY_CTX_free(ctx);
        return {};
    }

    signature.resize(sig_len);
    EVP_SIGNATURE_free(algorithm);
    EVP_PKEY_CTX_free(ctx);
    return signature;
}

bool PQIdentity::verify_message(const std::string& message,
                                const std::string& signature,
                                const std::string& public_bundle) {
    EVP_PKEY* signature_public_key = nullptr;
    EVP_PKEY* kem_public_key = nullptr;
    if (!bundle_to_public_keys(public_bundle, signature_public_key, kem_public_key)) {
        return false;
    }
    EVP_PKEY_free(kem_public_key);

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, signature_public_key, nullptr);
    EVP_SIGNATURE* algorithm = EVP_SIGNATURE_fetch(nullptr, SIGNATURE_ALGORITHM, nullptr);
    EVP_PKEY_free(signature_public_key);
    if (!ctx || !algorithm) {
        if (ctx) EVP_PKEY_CTX_free(ctx);
        if (algorithm) EVP_SIGNATURE_free(algorithm);
        return false;
    }

    const int rc = EVP_PKEY_verify_message_init(ctx, algorithm, nullptr);
    bool ok = false;
    if (rc == 1) {
        ok = (EVP_PKEY_verify(ctx,
                              reinterpret_cast<const unsigned char*>(signature.data()),
                              signature.size(),
                              reinterpret_cast<const unsigned char*>(message.data()),
                              message.size()) == 1);
    }

    EVP_SIGNATURE_free(algorithm);
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

bool PQIdentity::encapsulate_to_bundle(const std::string& public_bundle,
                                       std::string& ciphertext,
                                       std::string& shared_secret) {
    EVP_PKEY* signature_public_key = nullptr;
    EVP_PKEY* kem_public_key = nullptr;
    if (!bundle_to_public_keys(public_bundle, signature_public_key, kem_public_key)) {
        return false;
    }
    EVP_PKEY_free(signature_public_key);

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, kem_public_key, nullptr);
    EVP_PKEY_free(kem_public_key);
    if (!ctx) {
        return false;
    }

    size_t ciphertext_len = 0;
    size_t shared_secret_len = 0;
    if (EVP_PKEY_encapsulate_init(ctx, nullptr) != 1
        || EVP_PKEY_encapsulate(ctx, nullptr, &ciphertext_len, nullptr, &shared_secret_len) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    ciphertext.assign(ciphertext_len, '\0');
    shared_secret.assign(shared_secret_len, '\0');
    if (EVP_PKEY_encapsulate(
            ctx,
            reinterpret_cast<unsigned char*>(ciphertext.data()), &ciphertext_len,
            reinterpret_cast<unsigned char*>(shared_secret.data()), &shared_secret_len) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    ciphertext.resize(ciphertext_len);
    shared_secret.resize(shared_secret_len);
    EVP_PKEY_CTX_free(ctx);
    return true;
}

bool PQIdentity::decapsulate(const std::string& ciphertext,
                             std::string& shared_secret) const {
    if (!kem_keypair) {
        return false;
    }

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, kem_keypair, nullptr);
    if (!ctx) {
        return false;
    }

    size_t secret_len = 0;
    if (EVP_PKEY_decapsulate_init(ctx, nullptr) != 1
        || EVP_PKEY_decapsulate(
               ctx,
               nullptr, &secret_len,
               reinterpret_cast<const unsigned char*>(ciphertext.data()),
               ciphertext.size()) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    shared_secret.assign(secret_len, '\0');
    if (EVP_PKEY_decapsulate(
            ctx,
            reinterpret_cast<unsigned char*>(shared_secret.data()), &secret_len,
            reinterpret_cast<const unsigned char*>(ciphertext.data()),
            ciphertext.size()) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    shared_secret.resize(secret_len);
    EVP_PKEY_CTX_free(ctx);
    return true;
}

std::string PQIdentity::hkdf_sha256(const std::string& secret,
                                    const std::string& salt,
                                    const std::string& info,
                                    size_t out_len) {
    EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    EVP_KDF_CTX* ctx = kdf ? EVP_KDF_CTX_new(kdf) : nullptr;
    if (!kdf || !ctx) {
        if (ctx) EVP_KDF_CTX_free(ctx);
        if (kdf) EVP_KDF_free(kdf);
        return {};
    }

    std::string out(out_len, '\0');
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST,
                               const_cast<char*>("SHA256"), 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY,
                                const_cast<char*>(secret.data()),
                                secret.size()),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT,
                                const_cast<char*>(salt.data()),
                                salt.size()),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO,
                                const_cast<char*>(info.data()),
                                info.size()),
        OSSL_PARAM_END
    };

    if (EVP_KDF_derive(ctx,
                       reinterpret_cast<unsigned char*>(out.data()),
                       out.size(),
                       params) != 1) {
        EVP_KDF_CTX_free(ctx);
        EVP_KDF_free(kdf);
        return {};
    }

    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return out;
}

// ---------------------------------------------------------------------------
// Ed25519 VRF Implementation
// ---------------------------------------------------------------------------

Ed25519_VRF::Ed25519_VRF() {
}

Ed25519_VRF::~Ed25519_VRF() {
    if (keypair) {
        EVP_PKEY_free(keypair);
        keypair = nullptr;
    }
    initialized = false;
}

void Ed25519_VRF::generate_keypair() {
    std::array<unsigned char, 32> seed_bytes{};
    RAND_bytes(seed_bytes.data(), static_cast<int>(seed_bytes.size()));
    generate_keypair_from_seed(seed_bytes);
}

void Ed25519_VRF::generate_keypair_from_seed(const std::array<unsigned char, 32>& seed) {
    if (keypair) {
        EVP_PKEY_free(keypair);
        keypair = nullptr;
    }

    keypair = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed.data(), seed.size());
    if (!keypair) {
        initialized = false;
        return;
    }

    size_t pub_len = public_key.size();
    if (EVP_PKEY_get_raw_public_key(keypair, public_key.data(), &pub_len) != 1 || pub_len != public_key.size()) {
        EVP_PKEY_free(keypair);
        keypair = nullptr;
        initialized = false;
        return;
    }

    initialized = true;
}

std::array<unsigned char, 32> Ed25519_VRF::get_public_key() const {
    return public_key;
}

std::string Ed25519_VRF::get_public_key_hex() const {
    std::ostringstream oss;
    for (unsigned i = 0; i < public_key.size(); i++) {
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)public_key[i];
    }
    return oss.str();
}

std::pair<std::array<unsigned char, 64>, std::array<unsigned char, 80>>
Ed25519_VRF::compute_vrf(const std::string& message) const {
    if (!initialized) {
        return {{}, {}};
    }

    std::array<unsigned char, 64> vrf_output{};
    std::array<unsigned char, 80> vrf_proof{};

    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        return {{}, {}};
    }

    size_t sig_len = vrf_output.size();
    if (EVP_DigestSignInit(mdctx, nullptr, nullptr, nullptr, keypair) != 1 ||
        EVP_DigestSign(mdctx, vrf_output.data(), &sig_len,
                       reinterpret_cast<const unsigned char*>(message.data()), message.size()) != 1 ||
        sig_len != vrf_output.size()) {
        EVP_MD_CTX_free(mdctx);
        return {{}, {}};
    }

    EVP_MD_CTX_free(mdctx);

    std::copy(vrf_output.begin(), vrf_output.end(), vrf_proof.begin());
    std::string proof_tag = sha256::hash(message + get_public_key_hex());
    for (size_t i = 0; i < 16; ++i) {
        vrf_proof[64 + i] = static_cast<unsigned char>(std::stoul(proof_tag.substr(i * 2, 2), nullptr, 16));
    }

    return {vrf_output, vrf_proof};
}

bool Ed25519_VRF::verify_vrf(
    const std::string& message,
    const std::array<unsigned char, 64>& vrf_output,
    const std::array<unsigned char, 80>& vrf_proof,
    const std::array<unsigned char, 32>& public_key) {

    if (!std::equal(vrf_output.begin(), vrf_output.end(), vrf_proof.begin())) {
        return false;
    }

    EVP_PKEY* pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                               public_key.data(), public_key.size());
    if (!pub) return false;

    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        EVP_PKEY_free(pub);
        return false;
    }

    bool ok = false;
    if (EVP_DigestVerifyInit(mdctx, nullptr, nullptr, nullptr, pub) == 1) {
        ok = (EVP_DigestVerify(mdctx,
                               vrf_output.data(), vrf_output.size(),
                               reinterpret_cast<const unsigned char*>(message.data()), message.size()) == 1);
    }

    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pub);
    return ok;
}
