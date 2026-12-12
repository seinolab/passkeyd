use super::*;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, PointConversionForm},
    ecdsa::EcdsaSig,
    nid::Nid,
};
use rusqlite::params;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::{Passkey, PublicKeyCredential};

const ID: &[u8; 16] = b"example-passkey!";

fn authenticator_data(origin: &str, flags: u8, count: u32) -> Vec<u8> {
    let mut data = Sha256::digest(Origin::parse(origin).unwrap().host().as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&count.to_be_bytes());
    data
}

fn client_data(origin: &str, kind: &str, options: impl serde::Serialize) -> Vec<u8> {
    let options = serde_json::to_value(options).unwrap();
    serde_json::to_vec(&json!({
        "type": kind,
        "challenge": options["publicKey"]["challenge"],
        "origin": origin,
        "crossOrigin": false
    }))
    .unwrap()
}

fn register_key(auth: &Auth, user_id: Uuid, key: &EcKey<openssl::pkey::Private>) -> Passkey {
    let (options, state) = auth
        .webauthn
        .start_passkey_registration(user_id, "alice", "alice", None)
        .unwrap();
    let origin = auth.origin.as_str();
    let client = client_data(origin, "webauthn.create", options);
    let public = key
        .public_key()
        .to_bytes(
            key.group(),
            PointConversionForm::UNCOMPRESSED,
            &mut BigNumContext::new().unwrap(),
        )
        .unwrap();
    let mut data = authenticator_data(origin, 0x45, 0);
    data.extend_from_slice(&[0; 16]); // AAGUID
    data.extend_from_slice(&(ID.len() as u16).to_be_bytes());
    data.extend_from_slice(ID);
    // COSE EC2, ES256, P-256, followed by x/y coordinates.
    data.extend_from_slice(&[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
    data.extend_from_slice(&public[1..33]);
    data.extend_from_slice(&[0x22, 0x58, 32]);
    data.extend_from_slice(&public[33..]);
    // CBOR attestation map with format "none" and an empty statement.
    let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
    attestation.push(u8::try_from(data.len()).unwrap());
    attestation.extend(data);

    let response = credential(json!({
        "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
        "clientDataJSON": URL_SAFE_NO_PAD.encode(client),
    }));
    auth.webauthn
        .finish_passkey_registration(&serde_json::from_value(response).unwrap(), &state)
        .unwrap()
}

fn credential(response: Value) -> Value {
    let id = URL_SAFE_NO_PAD.encode(ID);
    json!({ "id": id, "rawId": id, "type": "public-key", "response": response })
}

fn signed_assertion(
    origin: &str,
    options: impl serde::Serialize,
    user_id: Uuid,
    private: &EcKey<openssl::pkey::Private>,
) -> Value {
    let client = client_data(origin, "webauthn.get", options);
    let data = authenticator_data(origin, 0x05, 1);
    let mut signed = data.clone();
    signed.extend_from_slice(&Sha256::digest(&client));
    let signature = EcdsaSig::sign(&Sha256::digest(&signed), private)
        .unwrap()
        .to_der()
        .unwrap();
    credential(json!({
        "authenticatorData": URL_SAFE_NO_PAD.encode(data),
        "clientDataJSON": URL_SAFE_NO_PAD.encode(client),
        "signature": URL_SAFE_NO_PAD.encode(signature),
        "userHandle": URL_SAFE_NO_PAD.encode(user_id.as_bytes()),
    }))
}

#[test]
fn authenticates_registered_key_and_rejects_assertion_replay() {
    let dir = std::env::temp_dir().join(format!("testapp-signed-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let auth = Auth {
        db: dir.join("testapp.sqlite"),
        webauthn: webauthn::auth_only().unwrap(),
        target: Target::auth_only(),
        pages: crate::auth::Pages::for_test("Test app"),
        session_ttl: crate::config::SESSION_TTL,
        origin: Origin::parse(webauthn::ORIGIN).unwrap(),
    };
    let conn = db::open(&auth.db).unwrap();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let private = EcKey::generate(&group).unwrap();
    let user_id = Uuid::new_v4();
    conn.execute(
        "INSERT INTO users VALUES (?1, ?2)",
        params!["alice", user_id.to_string()],
    )
    .unwrap();
    let passkey = register_key(&auth, user_id, &private);
    conn.execute(
        "INSERT INTO passkeys (credential_id, username, passkey) VALUES (?1, ?2, ?3)",
        params![ID, "alice", serde_json::to_string(&passkey).unwrap()],
    )
    .unwrap();

    let (options, state) = auth.webauthn.start_discoverable_authentication().unwrap();
    let browser = Uuid::new_v4();
    let id = db::discoverable_challenges::save(&conn, "testproj", "", browser, &state).unwrap();
    let response = signed_assertion(webauthn::ORIGIN, options, user_id, &private);
    let assertion: PublicKeyCredential = serde_json::from_value(response.clone()).unwrap();
    let mut wrong = response;
    wrong["response"]["userHandle"] = json!(URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes()));
    let wrong: PublicKeyCredential = serde_json::from_value(wrong).unwrap();
    let wrong_id =
        db::discoverable_challenges::save(&conn, "testproj", "", browser, &state).unwrap();
    assert_eq!(
        webauthn::authenticate(&auth, wrong_id, browser, "testproj", "", &wrong).unwrap_err(),
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        webauthn::authenticate(&auth, id, browser, "testproj", "", &assertion).unwrap(),
        "alice"
    );
    assert_eq!(
        webauthn::authenticate(&auth, id, browser, "testproj", "", &assertion).unwrap_err(),
        StatusCode::UNAUTHORIZED
    );
    drop(conn);
    fs::remove_dir_all(dir).unwrap();
}

mod session_login;
