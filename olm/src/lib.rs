use serde::Serialize;
use vodozemac::{
    Curve25519PublicKey,
    olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle},
};
use wasm_bindgen::prelude::*;

fn parse_account(pickle: &str) -> serde_json::Result<Account> {
    serde_json::from_str::<AccountPickle>(pickle).map(Account::from_pickle)
}

fn parse_session(pickle: &str) -> serde_json::Result<Session> {
    serde_json::from_str::<SessionPickle>(pickle).map(Session::from_pickle)
}

fn error(_: impl std::fmt::Display) -> JsError {
    JsError::new("Olm could not complete the requested operation")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Enrollment {
    account: AccountPickle,
    identity: String,
    prekeys: Vec<String>,
}

#[wasm_bindgen]
pub fn enroll() -> Result<String, JsError> {
    let mut account = Account::new();
    account.generate_one_time_keys(32);
    let mut prekeys: Vec<_> = account.one_time_keys().values().map(|key| key.to_base64()).collect();
    prekeys.sort_unstable();
    account.mark_keys_as_published();
    serde_json::to_string(&Enrollment {
        identity: account.curve25519_key().to_base64(),
        account: account.pickle(),
        prekeys,
    }).map_err(error)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Sent {
    session: SessionPickle,
    session_id: String,
    message: OlmMessage,
}

#[wasm_bindgen]
pub fn encrypt(
    existing: Option<String>, account: &str, identity: &str, prekey: Option<String>, plaintext: &[u8],
) -> Result<String, JsError> {
    let mut session = match existing {
        Some(pickle) => parse_session(&pickle).map_err(error)?,
        None => parse_account(account).map_err(error)?.create_outbound_session(
            SessionConfig::version_2(),
            Curve25519PublicKey::from_base64(identity).map_err(error)?,
            Curve25519PublicKey::from_base64(&prekey.ok_or_else(|| JsError::new("Missing prekey"))?).map_err(error)?,
        ).map_err(error)?,
    };
    let message = session.encrypt(plaintext).map_err(error)?;
    serde_json::to_string(&Sent { session_id: session.session_id(), session: session.pickle(), message }).map_err(error)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Received {
    account: Option<AccountPickle>,
    session: SessionPickle,
    session_id: String,
    plaintext: Vec<u8>,
}

#[wasm_bindgen]
pub fn decrypt(existing: Option<String>, account: &str, identity: &str, message: &str) -> Result<String, JsError> {
    let message: OlmMessage = serde_json::from_str(message).map_err(error)?;
    let (session, plaintext, changed) = match existing {
        Some(pickle) => {
            let mut session = parse_session(&pickle).map_err(error)?;
            let plaintext = session.decrypt(&message).map_err(error)?;
            (session, plaintext, None)
        }
        None => {
            let OlmMessage::PreKey(prekey) = message else { return Err(JsError::new("Missing session")); };
            let mut account = parse_account(account).map_err(error)?;
            let result = account.create_inbound_session(
                SessionConfig::version_2(), Curve25519PublicKey::from_base64(identity).map_err(error)?, &prekey,
            ).map_err(error)?;
            (result.session, result.plaintext, Some(account.pickle()))
        }
    };
    serde_json::to_string(&Received { session_id: session.session_id(), session: session.pickle(), account: changed, plaintext }).map_err(error)
}
