use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub const DEV_JWT_SECRET: &str = "84n-local-dev-jwt-secret-change-me";
pub const DEV_MASTER_KEY: &str = "84n-local-dev-master-key-change-me";
pub const ROLE_OWNER: &str = "owner";
pub const ROLE_OPERATOR: &str = "operator";
pub const ROLE_VIEWER: &str = "viewer";

pub fn valid_role(role: &str) -> bool {
    matches!(role, ROLE_OWNER | ROLE_OPERATOR | ROLE_VIEWER)
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn random_token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtClaims {
    pub sub: String,
    pub tenant_id: String,
    pub role: String,
    pub email: String,
    pub typ: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

pub fn encode_jwt(claims: &JwtClaims, secret: &str) -> Result<String, String> {
    let header = serde_json::json!({"alg": "HS256", "typ": "JWT"});
    let header_b64 =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|e| e.to_string())?);
    let payload_b64 =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).map_err(|e| e.to_string())?);
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).map_err(|e| e.to_string())?;
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{}.{}", signing_input, sig))
}

pub fn decode_jwt(token: &str, secret: &str) -> Result<JwtClaims, String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("malformed token".to_string());
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| "malformed token signature".to_string())?;
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).map_err(|e| e.to_string())?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| "invalid token signature".to_string())?;

    let payload = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| "malformed token payload".to_string())?;
    let claims: JwtClaims =
        serde_json::from_slice(&payload).map_err(|_| "invalid token payload".to_string())?;
    let now = chrono::Utc::now().timestamp();
    if claims.exp <= now {
        return Err("token expired".to_string());
    }
    if !valid_role(&claims.role) {
        return Err("invalid token role".to_string());
    }
    Ok(claims)
}

pub fn key_from_secret(secret: &str) -> [u8; 32] {
    let digest = Sha256::digest(secret.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn encrypt_secret(plaintext: &str, master_key: &str) -> Result<String, String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let key_bytes = key_from_secret(master_key);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let id = uuid::Uuid::new_v4();
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes[..16].copy_from_slice(id.as_bytes());
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "enc:v1:{}:{}",
        URL_SAFE_NO_PAD.encode(nonce_bytes),
        URL_SAFE_NO_PAD.encode(ct)
    ))
}

pub fn decrypt_secret(value: &str, master_key: &str) -> Result<String, String> {
    if value.is_empty() {
        return Ok(String::new());
    }
    if !value.starts_with("enc:v1:") {
        return Ok(value.to_string());
    }
    let mut parts = value.splitn(4, ':');
    let _prefix = parts.next();
    let _version = parts.next();
    let nonce_b64 = parts
        .next()
        .ok_or_else(|| "bad secret format".to_string())?;
    let ct_b64 = parts
        .next()
        .ok_or_else(|| "bad secret format".to_string())?;
    let nonce_bytes = URL_SAFE_NO_PAD
        .decode(nonce_b64)
        .map_err(|_| "bad secret nonce".to_string())?;
    if nonce_bytes.len() != 24 {
        return Err("bad secret nonce length".to_string());
    }
    let ct = URL_SAFE_NO_PAD
        .decode(ct_b64)
        .map_err(|_| "bad secret ciphertext".to_string())?;
    let key_bytes = key_from_secret(master_key);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let pt = cipher
        .decrypt(XNonce::from_slice(&nonce_bytes), ct.as_ref())
        .map_err(|_| "secret decrypt failed".to_string())?;
    String::from_utf8(pt).map_err(|_| "secret not utf8".to_string())
}

pub fn jwt_secret_from_env() -> String {
    std::env::var("E84N_JWT_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEV_JWT_SECRET.to_string())
}

pub fn master_key_from_env() -> String {
    std::env::var("E84N_MASTER_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEV_MASTER_KEY.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_roundtrip() {
        let h = hash_password("s3cret-pass").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("s3cret-pass", &h));
        assert!(!verify_password("wrong", &h));
    }

    #[test]
    fn jwt_roundtrip_and_tamper() {
        let now = chrono::Utc::now().timestamp();
        let claims = JwtClaims {
            sub: "u1".into(),
            tenant_id: "t1".into(),
            role: ROLE_OWNER.into(),
            email: "o@example.com".into(),
            typ: "access".into(),
            iat: now,
            exp: now + 3600,
            jti: "j1".into(),
        };
        let token = encode_jwt(&claims, "test-secret").unwrap();
        let decoded = decode_jwt(&token, "test-secret").unwrap();
        assert_eq!(decoded, claims);
        assert!(decode_jwt(&token, "other-secret").is_err());
        let tampered = format!("{}x", token);
        assert!(decode_jwt(&tampered, "test-secret").is_err());
    }

    #[test]
    fn secret_encrypt_roundtrip() {
        let enc = encrypt_secret("api-key-value", "master").unwrap();
        assert!(enc.starts_with("enc:v1:"));
        assert!(!enc.contains("api-key-value"));
        assert_eq!(decrypt_secret(&enc, "master").unwrap(), "api-key-value");
        assert_eq!(
            decrypt_secret("legacy-plain", "master").unwrap(),
            "legacy-plain"
        );
    }
}
