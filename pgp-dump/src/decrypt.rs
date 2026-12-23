//! Decrypts packets with a session key or a password.

use std::{io::Read, str::FromStr};

use derive_more::Display;
use pgp::{
    composed::{PlainSessionKey, decrypt_session_key_with_password},
    crypto::sym::SymmetricKeyAlgorithm,
    errors::{Error, Result},
    packet::{
        GnupgAeadDataConfig, Packet, PacketHeader, StreamDecryptor, SymEncryptedProtectedDataConfig,
    },
    types::{KeyVersion, S2kParams, SecretParams, StringToKey},
};

#[derive(Debug, Display, derive_more::Error)]
#[display("expected hexadecimal digits, optionally after a cipher number, such as 9:0123abcd")]
pub struct InvalidSessionKey;

/// What the user knows about encrypted data.
#[derive(Default)]
pub struct Secrets {
    pub session_key: Option<SessionKey>,
    /// Opens messages and secret keys.
    pub password: Option<String>,
}

/// The key that encrypts the data of a message.
#[derive(Clone)]
pub struct SessionKey {
    cipher: Option<SymmetricKeyAlgorithm>,
    key: Vec<u8>,
}

impl FromStr for SessionKey {
    type Err = InvalidSessionKey;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        let (cipher, digits) = match text.trim().split_once(':') {
            Some((cipher, digits)) => {
                // GnuPG puts the encryption mode after the cipher, as in "9.2:".
                let cipher = cipher.split('.').next().unwrap_or(cipher);
                let cipher = cipher.parse::<u8>().map_err(|_| InvalidSessionKey)?;
                (Some(cipher.into()), digits)
            }
            None => (None, text.trim()),
        };
        let key = hex::decode(digits).map_err(|_| InvalidSessionKey)?;
        if key.is_empty() {
            return Err(InvalidSessionKey);
        }
        Ok(Self { cipher, key })
    }
}

impl SessionKey {
    /// Decrypts the body of a packet with a session key for a password.
    pub(crate) fn from_password(header: PacketHeader, body: &[u8], password: &str) -> Result<Self> {
        let Packet::SymKeyEncryptedSessionKey(packet) = Packet::from_reader(header, body)? else {
            return Err("the packet has no session key".to_string().into());
        };
        if let Some(s2k) = packet.s2k() {
            check_memory(s2k)?;
        }
        let session_key = decrypt_session_key_with_password(&packet, &password.into())?;
        let key = match &session_key {
            PlainSessionKey::V3_4 { key, .. }
            | PlainSessionKey::V5 { key }
            | PlainSessionKey::V6 { key } => key.as_ref().to_vec(),
        };
        Ok(Self {
            cipher: session_key.sym_algorithm(),
            key,
        })
    }

    /// Decrypts the body of an encrypted data packet, and names the cipher.
    pub(crate) fn decrypt(
        &self,
        header: PacketHeader,
        body: &[u8],
    ) -> Result<(Vec<u8>, SymmetricKeyAlgorithm)> {
        match Packet::from_reader(header, body)? {
            Packet::SymEncryptedProtectedData(data) => {
                let ciphers = match data.config() {
                    SymEncryptedProtectedDataConfig::V2 { sym_alg, .. } => {
                        vec![*sym_alg]
                    }
                    _ => self.ciphers(),
                };
                first_success(ciphers, |cipher| {
                    data.decrypt(&self.key, Some(cipher), Default::default())
                })
            }
            Packet::GnupgAeadData(_) => {
                let mut rest = body;
                let config = GnupgAeadDataConfig::try_from_reader(&mut rest)?;
                let decryptor = StreamDecryptor::gnupg_aead(
                    config.sym_alg,
                    config.aead,
                    config.chunk_size,
                    &self.key,
                    &config.iv,
                    rest,
                )?;
                Ok((read_all(decryptor)?, config.sym_alg))
            }
            // Nothing in this packet shows that a cipher is wrong, so guessing yields garbage.
            _ => {
                let cipher = self.cipher.ok_or_else(|| {
                    "the session key needs a cipher, such as 9:0123abcd".to_string()
                })?;
                let decryptor = cipher.stream_decryptor_unprotected(&self.key, body)?;
                Ok((read_all(decryptor)?, cipher))
            }
        }
    }

    /// Returns the ciphers the key may be for, going by its length.
    fn ciphers(&self) -> Vec<SymmetricKeyAlgorithm> {
        use SymmetricKeyAlgorithm::*;

        if let Some(cipher) = self.cipher {
            return vec![cipher];
        }
        let all = [
            AES256,
            AES192,
            AES128,
            Camellia256,
            Camellia192,
            Camellia128,
            Twofish,
            TripleDES,
            CAST5,
            Blowfish,
            IDEA,
        ];
        let matching = all.into_iter();
        matching
            .filter(|cipher| cipher.key_size() == self.key.len())
            .collect()
    }
}

/// Decrypts the secret part of a key packet.
pub(crate) fn secret_key(header: PacketHeader, body: &[u8], password: &str) -> Result<Vec<u8>> {
    let packet = Packet::from_reader(header, body)?;
    let params = match &packet {
        Packet::SecretKey(key) => key.secret_params(),
        Packet::SecretSubkey(key) => key.secret_params(),
        _ => return Err("the packet has no secret key".to_string().into()),
    };
    if let SecretParams::Encrypted(params) = params
        && let S2kParams::Aead { s2k, .. } = params.string_to_key_params()
    {
        check_memory(s2k)?;
    }
    let password = password.into();
    let mut bytes = Vec::new();
    // Other versions add a checksum that is not part of the encrypted data.
    let version = KeyVersion::V6;
    match &packet {
        Packet::SecretKey(key) => {
            key.unlock(&password, |_, secret| secret.to_writer(&mut bytes, version))??;
        }
        Packet::SecretSubkey(key) => {
            key.unlock(&password, |_, secret| secret.to_writer(&mut bytes, version))??;
        }
        _ => {}
    }
    Ok(bytes)
}

/// Refuses Argon2 settings that do not fit the address space, as is common in a browser.
fn check_memory(s2k: &StringToKey) -> Result<()> {
    if let StringToKey::Argon2 { m_enc, .. } = s2k
        && u32::from(*m_enc) + 10 >= isize::BITS - 1
    {
        let text = format!("Argon2 takes 2^{m_enc} KiB of memory here, which is too much");
        return Err(text.into());
    }
    Ok(())
}

fn first_success(
    ciphers: Vec<SymmetricKeyAlgorithm>,
    decrypt: impl Fn(SymmetricKeyAlgorithm) -> Result<Vec<u8>>,
) -> Result<(Vec<u8>, SymmetricKeyAlgorithm)> {
    let mut failure = Error::from("no cipher takes a session key of this length".to_string());
    for cipher in ciphers {
        match decrypt(cipher) {
            Ok(plaintext) => return Ok((plaintext, cipher)),
            Err(err) => failure = err,
        }
    }
    Err(failure)
}

fn read_all(mut reader: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    Ok(bytes)
}
