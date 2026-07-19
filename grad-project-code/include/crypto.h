#pragma once
#include<ADS.h>
#include <openssl/evp.h>   // EVP_PKEY
#include <openssl/bio.h>   // BIO
#include <openssl/pem.h>   // PEM read/write
#include <string>
#include <array>
#include <vector>

class RSA_wrapper {
	EVP_PKEY* pub_key = nullptr;
	EVP_PKEY* priv_key = nullptr;
	EVP_PKEY_CTX* RSA_alg = nullptr;

public:
	void generate_rsa_key(int bits = 4096);
	// simple getters/setters are defined inline
	EVP_PKEY* get_pub_key() { return pub_key; }
	EVP_PKEY* get_priv_key() { return priv_key; }
	void set_pub_key(EVP_PKEY *p) { pub_key = p; }
	void set_priv_key(EVP_PKEY *p) { priv_key = p; }
	std::string pem_encode_key(EVP_PKEY* key, bool is_public);
	EVP_PKEY* pem_decode_key(const std::string& pem_data, bool is_public);
	std::string encrypt(EVP_PKEY* pubkey,const std::string& plaintext);
	std::string decrypt(const std::string& ciphertext);
	std::string sign(const std::string& message);
	RSA_wrapper();
	~RSA_wrapper();
	RSA_wrapper(const RSA_wrapper&) = delete;
	RSA_wrapper& operator=(const RSA_wrapper&) = delete;
};

class sha256 {

	public:
		static std::string hash(const std::string& data);
		static std::string hash(const std::string& data, const std::string& AES_key);
		static bool verify(const std::string& data, const std::string& hash);
		static bool verify(const std::string& data, const std::string& hash, const std::string& AES_key);

};

class AES_wrapper {

    EVP_CIPHER* cipher = nullptr;
    EVP_PKEY* k = nullptr;
public:
    std::string encrypt(const std::string &);
    std::string decrypt(const std::string &);
    bool generate_key();
    void set(const std::string &);
    void set(EVP_PKEY *);
    std::string get_key_string();
    EVP_PKEY* get_key();
    AES_wrapper();
    ~AES_wrapper();
    AES_wrapper(const AES_wrapper&) = delete;
    AES_wrapper& operator=(const AES_wrapper&) = delete;
};

class PQIdentity {
    EVP_PKEY* signature_keypair = nullptr;
    EVP_PKEY* kem_keypair = nullptr;

    static constexpr const char* SIGNATURE_ALGORITHM = "ML-DSA-65";
    static constexpr const char* KEM_ALGORITHM = "ML-KEM-768";

    static EVP_PKEY* generate_keypair(const char* algorithm_name);
    static std::string pem_encode_key(EVP_PKEY* key, bool is_public);
    static EVP_PKEY* pem_decode_public_key(const std::string& pem_data);
    static EVP_PKEY* pem_decode_private_key(const std::string& pem_data);
    static std::string encode_bundle_field(const std::string& value);

public:
    PQIdentity();
    ~PQIdentity();
    PQIdentity(const PQIdentity&) = delete;
    PQIdentity& operator=(const PQIdentity&) = delete;

    bool generate();
    bool is_initialized() const;

    std::string serialize_public_bundle() const;
    std::string serialize_private_bundle() const;
    bool load_private_bundle(const std::string& bundle);
    static std::string build_public_bundle(const std::string& signature_public_pem,
                                           const std::string& kem_public_pem);
    static std::string build_private_bundle(const std::string& signature_private_pem,
                                            const std::string& kem_private_pem);
    static bool parse_public_bundle(const std::string& bundle,
                                    std::string& signature_alg,
                                    std::string& kem_alg,
                                    std::string& signature_public_pem,
                                    std::string& kem_public_pem);
    static bool parse_private_bundle(const std::string& bundle,
                                     std::string& signature_alg,
                                     std::string& kem_alg,
                                     std::string& signature_private_pem,
                                     std::string& kem_private_pem);
    static bool bundle_to_public_keys(const std::string& bundle,
                                      EVP_PKEY*& signature_public_key,
                                      EVP_PKEY*& kem_public_key);

    static std::string bundle_hash(const std::string& bundle);

    std::string sign_message(const std::string& message) const;
    static bool verify_message(const std::string& message,
                               const std::string& signature,
                               const std::string& public_bundle);

    static bool encapsulate_to_bundle(const std::string& public_bundle,
                                      std::string& ciphertext,
                                      std::string& shared_secret);
    bool decapsulate(const std::string& ciphertext,
                     std::string& shared_secret) const;

    static std::string hkdf_sha256(const std::string& secret,
                                   const std::string& salt,
                                   const std::string& info,
                                   size_t out_len);
};

// ---------------------------------------------------------------------------
// Ed25519 VRF support for head election
// Replaces SHA256 grinding with cryptographic Ed25519 VRF
// ---------------------------------------------------------------------------
class Ed25519_VRF {
private:
    EVP_PKEY* keypair = nullptr;
    std::array<unsigned char, 32> public_key{};
    bool initialized = false;

public:
    Ed25519_VRF();
    ~Ed25519_VRF();
    
    // Generate a new Ed25519 keypair
    void generate_keypair();
    
    // Generate keypair from a seed (32 bytes)
    void generate_keypair_from_seed(const std::array<unsigned char, 32>& seed);
    
    // Get public key as a binary blob
    std::array<unsigned char, 32> get_public_key() const;
    
    // Get public key as hex string
    std::string get_public_key_hex() const;
    
    // Compute VRF output and proof for a given input
    // Returns pair: (vrf_output_64_bytes, vrf_proof_80_bytes)
    std::pair<std::array<unsigned char, 64>, std::array<unsigned char, 80>>
        compute_vrf(const std::string& message) const;
    
    // Verify VRF proof (static method for public key)
    static bool verify_vrf(
        const std::string& message,
        const std::array<unsigned char, 64>& vrf_output,
        const std::array<unsigned char, 80>& vrf_proof,
        const std::array<unsigned char, 32>& public_key);
};
