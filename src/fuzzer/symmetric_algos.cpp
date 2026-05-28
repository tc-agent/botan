/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "fuzzers.h"

#include <botan/aead.h>
#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/hash.h>
#include <botan/kdf.h>
#include <botan/mac.h>
#include <botan/pwdhash.h>
#include <botan/stream_cipher.h>
#include <botan/xof.h>

#include <cstring>
#include <iterator>
#include <string_view>

namespace {

// Hard-coded algorithm names. A multiplexer fuzzer can't realistically discover
// these strings through mutation, so the harness picks from this fixed list.

constexpr std::string_view BLOCK_CIPHERS[] = {
   "AES-128",
   "AES-192",
   "AES-256",
   "ARIA-128",
   "ARIA-192",
   "ARIA-256",
   "Blowfish",
   "Camellia-128",
   "Camellia-192",
   "Camellia-256",
   "CAST-128",
   "DES",
   "TripleDES",
   "GOST-28147-89",
   "IDEA",
   "Kuznyechik",
   "Noekeon",
   "SEED",
   "SHACAL2",
   "SM4",
   "Serpent",
   "Twofish",
   "Threefish-512",
   "Cascade(AES-128,Serpent)",
};

constexpr std::string_view HASHES[] = {
   "BLAKE2b",
   "BLAKE2b(256)",
   "BLAKE2s",
   "BLAKE2s(128)",
   "MD4",
   "MD5",
   "RIPEMD-160",
   "SHA-1",
   "SHA-224",
   "SHA-256",
   "SHA-384",
   "SHA-512",
   "SHA-512-256",
   "SHA-3(224)",
   "SHA-3(256)",
   "SHA-3(384)",
   "SHA-3(512)",
   "SHAKE-128(256)",
   "SHAKE-256(512)",
   "Keccak-1600(256)",
   "Keccak-1600(384)",
   "Keccak-1600(512)",
   "SM3",
   "Streebog-256",
   "Streebog-512",
   "GOST-34.11",
   "Whirlpool",
   "Skein-512",
   "Ascon-Hash256",
   "Parallel(SHA-256,SHA-512)",
   "Comb4P(SHA-256,SHA-512)",
   "Truncated(SHA-256,128)",
};

constexpr std::string_view MACS[] = {
   "HMAC(SHA-1)",
   "HMAC(SHA-256)",
   "HMAC(SHA-512)",
   "HMAC(SHA-3(256))",
   "CMAC(AES-128)",
   "CMAC(AES-256)",
   "CMAC(Blowfish)",
   "GMAC(AES-128)",
   "GMAC(AES-256)",
   "Poly1305",
   "X9.19-MAC",
   "KMAC-128(256)",
   "KMAC-256(512)",
   "SipHash(2,4)",
   "Blake2b",
   "Blake2b(256)",
};

constexpr std::string_view STREAM_CIPHERS[] = {
   "ChaCha(8)",
   "ChaCha(12)",
   "ChaCha(20)",
   "Salsa20",
   "XSalsa20",
   "OFB(AES-128)",
   "OFB(AES-256)",
   "CTR(AES-128)",
   "CTR(AES-256)",
   "CTR(Serpent)",
   "RC4",
   "RC4(8)",
};

constexpr std::string_view CIPHER_MODES[] = {
   "AES-128/CBC/NoPadding",
   "AES-128/CBC/PKCS7",
   "AES-128/CBC/OneAndZeros",
   "AES-128/CBC/X9.23",
   "AES-128/CBC/ESP",
   "AES-128/CBC/CTS",
   "AES-128/CFB",
   "AES-128/CFB(8)",
   "AES-128/CTR-BE",
   "AES-256/CBC/PKCS7",
   "AES-256/CFB",
   "AES-256/CTR-BE",
   "Serpent/CBC/PKCS7",
   "Twofish/CBC/PKCS7",
};

constexpr std::string_view AEADS[] = {
   "AES-128/CCM",
   "AES-128/CCM(8,3)",
   "AES-128/GCM",
   "AES-128/GCM(8)",
   "AES-128/EAX",
   "AES-128/SIV",
   "AES-128/OCB",
   "AES-256/CCM",
   "AES-256/GCM",
   "AES-256/EAX",
   "AES-256/SIV",
   "AES-256/OCB",
   "ChaCha20Poly1305",
};

constexpr std::string_view KDFS[] = {
   "HKDF(SHA-256)",
   "HKDF(SHA-512)",
   "HKDF-Extract(SHA-256)",
   "HKDF-Expand(SHA-256)",
   "KDF1(SHA-256)",
   "KDF2(SHA-256)",
   "KDF1-18033(SHA-256)",
   "X9.42-PRF(SHA-256)",
   "TLS-12-PRF(SHA-256)",
   "SP800-56A(SHA-256)",
   "SP800-56C(SHA-256)",
   "SP800-108-Counter(SHA-256)",
   "SP800-108-Feedback(SHA-256)",
   "SP800-108-Pipeline(SHA-256)",
};

constexpr std::string_view XOFS[] = {
   "SHAKE-128",
   "SHAKE-256",
   "Ascon-XOF128",
};

// Each entry is {algo_name, i1, i2, i3} where i1/i2/i3 are the
// from_params arguments. Values are deliberately tiny to keep the
// fuzzer iteration cost low.
struct PwhashParams {
   std::string_view name;
   size_t i1;
   size_t i2;
   size_t i3;
};

constexpr PwhashParams PWHASHES[] = {
   {"PBKDF2(SHA-1)", 1, 0, 0},
   {"PBKDF2(SHA-256)", 1, 0, 0},
   {"PBKDF2(HMAC(SHA-256))", 1, 0, 0},
   {"Scrypt", 2, 1, 1},
   {"Argon2d", 8, 1, 1},
   {"Argon2i", 8, 1, 1},
   {"Argon2id", 8, 1, 1},
   {"Bcrypt-PBKDF", 1, 0, 0},
   {"OpenPGP-S2K(SHA-256)", 1, 0, 0},
};

void exercise_block_cipher(std::string_view name, std::span<const uint8_t> data) {
   auto bc = Botan::BlockCipher::create(name);
   if(!bc) {
      return;
   }
   const auto key_spec = bc->key_spec();
   const size_t key_len = key_spec.minimum_keylength();
   if(data.size() < key_len) {
      return;
   }
   bc->set_key(data.subspan(0, key_len));
   const size_t bs = bc->block_size();
   std::vector<uint8_t> block(bs, 0);
   if(data.size() >= key_len + bs) {
      std::memcpy(block.data(), data.data() + key_len, bs);
   }
   bc->encrypt(block);
   bc->decrypt(block);
}

void exercise_hash(std::string_view name, std::span<const uint8_t> data) {
   auto h = Botan::HashFunction::create(name);
   if(!h) {
      return;
   }
   h->update(data);
   auto out = h->final_stdvec();

   // Exercise the copy_state() path on a partially-updated hash.
   auto h2 = Botan::HashFunction::create(name);
   if(h2 && !data.empty()) {
      h2->update(data.subspan(0, data.size() / 2));
      auto snapshot = h2->copy_state();
      if(snapshot) {
         snapshot->update(data.subspan(data.size() / 2));
         snapshot->final();
      }
      h2->update(data.subspan(data.size() / 2));
      h2->final();
   }
}

void exercise_mac(std::string_view name, std::span<const uint8_t> data) {
   auto mac = Botan::MessageAuthenticationCode::create(name);
   if(!mac) {
      return;
   }
   const auto key_spec = mac->key_spec();
   const size_t key_len = key_spec.minimum_keylength();
   if(data.size() < key_len) {
      return;
   }
   mac->set_key(data.subspan(0, key_len));
   mac->update(data.subspan(key_len));
   mac->final();
}

void exercise_stream_cipher(std::string_view name, std::span<const uint8_t> data) {
   auto sc = Botan::StreamCipher::create(name);
   if(!sc) {
      return;
   }
   const auto key_spec = sc->key_spec();
   const size_t key_len = key_spec.minimum_keylength();
   if(data.size() < key_len) {
      return;
   }
   sc->set_key(data.subspan(0, key_len));
   auto remaining = data.subspan(key_len);
   // Some ciphers require a non-empty IV; skip the call entirely otherwise.
   const size_t iv_len = sc->default_iv_length();
   if(iv_len > 0) {
      if(remaining.size() < iv_len) {
         return;
      }
      sc->set_iv(remaining.subspan(0, iv_len));
      remaining = remaining.subspan(iv_len);
   }
   std::vector<uint8_t> buf(remaining.begin(), remaining.end());
   sc->encipher(buf);
}

void exercise_cipher_mode(std::string_view name, std::span<const uint8_t> data, Botan::Cipher_Dir dir) {
   auto cm = Botan::Cipher_Mode::create(name, dir);
   if(!cm) {
      return;
   }
   const auto key_spec = cm->key_spec();
   const size_t key_len = key_spec.minimum_keylength();
   if(data.size() < key_len) {
      return;
   }
   cm->set_key(data.subspan(0, key_len));
   auto remaining = data.subspan(key_len);
   const size_t nonce_len = cm->default_nonce_length();
   if(remaining.size() < nonce_len) {
      return;
   }
   try {
      cm->start(remaining.subspan(0, nonce_len));
   } catch(const Botan::Exception&) {
      return;
   }
   remaining = remaining.subspan(nonce_len);

   Botan::secure_vector<uint8_t> buf(remaining.begin(), remaining.end());
   const size_t min_final = cm->minimum_final_size();
   if(buf.size() < min_final) {
      return;
   }
   try {
      cm->finish(buf);
   } catch(const Botan::Exception&) {}
}

void exercise_aead(std::string_view name, std::span<const uint8_t> data, Botan::Cipher_Dir dir) {
   auto aead = Botan::AEAD_Mode::create(name, dir);
   if(!aead) {
      return;
   }
   const auto key_spec = aead->key_spec();
   const size_t key_len = key_spec.minimum_keylength();
   if(data.size() < key_len) {
      return;
   }
   aead->set_key(data.subspan(0, key_len));
   auto remaining = data.subspan(key_len);

   // Choose a nonce length the mode accepts.
   size_t nonce_len = aead->default_nonce_length();
   if(!aead->valid_nonce_length(nonce_len)) {
      nonce_len = 12;
   }
   if(remaining.size() < nonce_len) {
      return;
   }

   // Reserve some bytes for "associated data" if any remain after nonce + min_final.
   const size_t min_final = aead->minimum_final_size();
   if(remaining.size() < nonce_len + min_final) {
      return;
   }
   const size_t ad_len = std::min<size_t>(8, remaining.size() - nonce_len - min_final);
   aead->set_associated_data(remaining.subspan(nonce_len, ad_len));
   try {
      aead->start(remaining.subspan(0, nonce_len));
   } catch(const Botan::Exception&) {
      return;
   }
   Botan::secure_vector<uint8_t> buf(remaining.begin() + nonce_len + ad_len, remaining.end());
   try {
      aead->finish(buf);
   } catch(const Botan::Exception&) {}
}

void exercise_kdf(std::string_view name, std::span<const uint8_t> data) {
   auto kdf = Botan::KDF::create(name);
   if(!kdf) {
      return;
   }
   // Partition input: 8 bytes secret, 8 bytes salt, 8 bytes label. Output
   // length derives from the first byte of the secret.
   if(data.size() < 24) {
      return;
   }
   const size_t out_len = 1 + (data[0] % 64);
   kdf->derive_key(out_len, data.subspan(0, 8), data.subspan(8, 8), data.subspan(16, 8));
}

void exercise_xof(std::string_view name, std::span<const uint8_t> data) {
   auto xof = Botan::XOF::create(name);
   if(!xof) {
      return;
   }
   xof->update(data);
   std::vector<uint8_t> out(64);
   xof->output(out);
}

void exercise_pwhash(const PwhashParams& p, std::span<const uint8_t> data) {
   auto family = Botan::PasswordHashFamily::create(p.name);
   if(!family) {
      return;
   }
   std::unique_ptr<Botan::PasswordHash> ph;
   try {
      ph = family->from_params(p.i1, p.i2, p.i3);
   } catch(const Botan::Exception&) {
      return;
   }
   if(!ph) {
      return;
   }
   if(data.size() < 1) {
      return;
   }
   // Partition: 1 byte password length, then password, then salt.
   const size_t pw_len = std::min<size_t>(data[0], data.size() - 1);
   const auto password = std::string_view(reinterpret_cast<const char*>(data.data() + 1), pw_len);
   const auto salt = data.subspan(1 + pw_len);
   uint8_t out[32];
   try {
      ph->derive_key(out, sizeof(out), password.data(), password.size(), salt.data(), salt.size());
   } catch(const Botan::Exception&) {}
}

}  // namespace

void fuzz(std::span<const uint8_t> in) {
   if(in.size() < 2) {
      return;
   }

   const uint8_t cat = in[0];
   const uint8_t idx = in[1];
   const auto data = in.subspan(2);

   try {
      switch(cat % 11) {
         case 0:
            exercise_block_cipher(BLOCK_CIPHERS[idx % std::size(BLOCK_CIPHERS)], data);
            break;
         case 1:
            exercise_hash(HASHES[idx % std::size(HASHES)], data);
            break;
         case 2:
            exercise_mac(MACS[idx % std::size(MACS)], data);
            break;
         case 3:
            exercise_stream_cipher(STREAM_CIPHERS[idx % std::size(STREAM_CIPHERS)], data);
            break;
         case 4:
            exercise_cipher_mode(
               CIPHER_MODES[idx % std::size(CIPHER_MODES)], data, Botan::Cipher_Dir::Encryption);
            break;
         case 5:
            exercise_cipher_mode(
               CIPHER_MODES[idx % std::size(CIPHER_MODES)], data, Botan::Cipher_Dir::Decryption);
            break;
         case 6:
            exercise_aead(AEADS[idx % std::size(AEADS)], data, Botan::Cipher_Dir::Encryption);
            break;
         case 7:
            exercise_aead(AEADS[idx % std::size(AEADS)], data, Botan::Cipher_Dir::Decryption);
            break;
         case 8:
            exercise_kdf(KDFS[idx % std::size(KDFS)], data);
            break;
         case 9:
            exercise_xof(XOFS[idx % std::size(XOFS)], data);
            break;
         case 10:
            exercise_pwhash(PWHASHES[idx % std::size(PWHASHES)], data);
            break;
      }
   } catch(const Botan::Exception&) {}
}
