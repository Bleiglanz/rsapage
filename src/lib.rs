#![warn(clippy::pedantic)]

mod crypto;

use std::cell::RefCell;

use base64::prelude::*;
use wasm_bindgen::prelude::*;
use web_sys::{Event, HtmlInputElement, HtmlTextAreaElement, KeyboardEvent};

use rand::Rng;
use rsa::pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::{RsaPrivateKey, RsaPublicKey};

use crypto::{
    fingerprint, generate_keypair, hybrid_decrypt, hybrid_encrypt, key_info, sign, verify,
    AES_KEY_LEN, AES_NONCE_LEN, KEY_BITS,
};

const MSG_BEGIN: &str = "--- BEGIN ENCRYPTED MESSAGE ---";
const MSG_END: &str = "--- END ENCRYPTED MESSAGE ---";
const SIG_BEGIN: &str = "--- BEGIN SIGNATURE ---";
const SIG_END: &str = "--- END SIGNATURE ---";
const KEY_BEGIN: &str = "--- BEGIN SENDER PUBLIC KEY ---";
const KEY_END: &str = "--- END SENDER PUBLIC KEY ---";
const FP_PREFIX: &str = "Fingerprint: ";

thread_local! {
    static PUB_KEY: RefCell<Option<RsaPublicKey>> = const { RefCell::new(None) };
    static PRIV_KEY: RefCell<Option<RsaPrivateKey>> = const { RefCell::new(None) };
    static PUB_PEM: RefCell<String> = const { RefCell::new(String::new()) };
}

fn doc() -> web_sys::Document {
    web_sys::window().unwrap().document().unwrap()
}

fn set_text(id: &str, text: &str) {
    doc().get_element_by_id(id).unwrap().set_text_content(Some(text));
}

fn textarea_val(id: &str) -> String {
    let el: HtmlTextAreaElement = doc()
        .get_element_by_id(id)
        .unwrap()
        .dyn_into()
        .unwrap();
    el.value()
}

fn set_textarea(id: &str, val: &str) {
    let el: HtmlTextAreaElement = doc()
        .get_element_by_id(id)
        .unwrap()
        .dyn_into()
        .unwrap();
    el.set_value(val);
}

/// Format the outgoing email: ciphertext + signature + sender's public key + fingerprint
fn format_email(ciphertext_b64: &str, signature_b64: &str, sender_pub_pem: &str, sender_fp: &str) -> String {
    format!(
        "{MSG_BEGIN}\n{ciphertext_b64}\n{MSG_END}\n\n\
         {SIG_BEGIN}\n{signature_b64}\n{SIG_END}\n\n\
         {KEY_BEGIN}\n{sender_pub_pem}{KEY_END}\n\n\
         {FP_PREFIX}{sender_fp}"
    )
}

struct ParsedEmail {
    ciphertext: String,
    signature: Option<String>,
    pubkey: String,
    fingerprint_claimed: Option<String>,
}

fn parse_email(text: &str) -> Result<ParsedEmail, String> {
    let msg_start = text.find(MSG_BEGIN)
        .ok_or("Could not find '--- BEGIN ENCRYPTED MESSAGE ---'.\nMake sure you pasted the complete message.")?;
    let msg_end = text.find(MSG_END)
        .ok_or("Could not find '--- END ENCRYPTED MESSAGE ---'.\nThe message appears to be truncated.")?;
    let ciphertext = text[msg_start + MSG_BEGIN.len()..msg_end].trim().to_string();

    let signature = if let (Some(sig_start), Some(sig_end)) = (text.find(SIG_BEGIN), text.find(SIG_END)) {
        Some(text[sig_start + SIG_BEGIN.len()..sig_end].trim().to_string())
    } else {
        None
    };

    let key_start = text.find(KEY_BEGIN)
        .ok_or("Could not find '--- BEGIN SENDER PUBLIC KEY ---'.\nThe sender's public key is missing from this message.")?;
    let key_end = text.find(KEY_END)
        .ok_or("Could not find '--- END SENDER PUBLIC KEY ---'.\nThe public key block appears to be truncated.")?;
    let pubkey = text[key_start + KEY_BEGIN.len()..key_end].trim().to_string();

    let fingerprint_claimed = text.lines()
        .find(|l| l.starts_with(FP_PREFIX))
        .map(|l| l[FP_PREFIX.len()..].trim().to_string());

    Ok(ParsedEmail { ciphertext, signature, pubkey, fingerprint_claimed })
}

const WORDLIST: &[&str] = &[
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
    "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
    "acoustic", "acquire", "across", "action", "actor", "actress", "actual", "adapt",
    "address", "adjust", "admit", "adult", "advance", "advice", "aerobic", "affair",
    "afford", "afraid", "again", "agent", "agree", "ahead", "aim", "air",
    "airport", "aisle", "alarm", "album", "alcohol", "alert", "alien", "alley",
    "allow", "almost", "alone", "alpha", "already", "also", "alter", "always",
    "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient",
    "anger", "angle", "angry", "animal", "ankle", "announce", "annual", "another",
    "answer", "antenna", "antique", "anxiety", "any", "apart", "apology", "appear",
    "apple", "approve", "april", "arch", "arctic", "area", "arena", "argue",
    "arm", "armed", "armor", "army", "around", "arrange", "arrest", "arrive",
    "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault",
    "asset", "assist", "assume", "asthma", "athlete", "atom", "attack", "attend",
    "auction", "audit", "august", "aunt", "author", "auto", "avocado", "avoid",
    "awake", "aware", "awesome", "awful", "awkward", "axis", "baby", "bachelor",
    "bacon", "badge", "bag", "balance", "balcony", "ball", "bamboo", "banana",
    "banner", "bar", "barely", "bargain", "barrel", "base", "basic", "basket",
    "battle", "beach", "bean", "beauty", "because", "become", "beef", "before",
    "begin", "behave", "behind", "believe", "below", "bench", "benefit", "best",
    "betray", "better", "between", "beyond", "bicycle", "bid", "bike", "bind",
    "biology", "bird", "birth", "bitter", "black", "blade", "blame", "blanket",
    "blast", "bleak", "bless", "blind", "blood", "blossom", "blow", "blue",
    "blur", "blush", "board", "boat", "body", "boil", "bomb", "bone",
    "bonus", "book", "boost", "border", "boring", "borrow", "boss", "bottom",
    "bounce", "box", "brain", "brand", "brass", "brave", "bread", "breeze",
    "brick", "bridge", "brief", "bright", "bring", "brisk", "broccoli", "broken",
    "bronze", "broom", "brother", "brown", "brush", "bubble", "buddy", "budget",
    "buffalo", "build", "bulb", "bulk", "bullet", "bundle", "bunny", "burden",
    "burger", "burst", "bus", "business", "busy", "butter", "buyer", "buzz",
    "cabbage", "cabin", "cable", "cactus", "cage", "cake", "call", "calm",
    "camera", "camp", "canal", "cancel", "candy", "cannon", "canoe", "canvas",
    "canyon", "capable", "capital", "captain", "carbon", "card", "cargo", "carpet",
    "carry", "cart", "case", "cash", "casino", "castle", "casual", "catalog",
    "catch", "category", "cattle", "caught", "cause", "caution", "cave", "ceiling",
    "celery", "cement", "census", "century", "cereal", "certain", "chair", "chalk",
    "champion", "change", "chaos", "chapter", "charge", "chase", "cheap", "cheese",
    "cherry", "chest", "chicken", "chief", "child", "chimney", "choice", "chunk",
    "circle", "citizen", "city", "civil", "claim", "clap", "clarify", "claw",
    "clay", "clean", "clerk", "clever", "click", "client", "cliff", "climb",
    "clinic", "clip", "clock", "close", "cloth", "cloud", "clown", "club",
    "cluster", "clutch", "coach", "coast", "coconut", "code", "coffee", "coil",
    "column", "combine", "come", "comfort", "comic", "common", "company", "concert",
    "conduct", "confirm", "congress", "connect", "consider", "control", "convince", "cook",
    "coral", "core", "corn", "correct", "cost", "cotton", "couch", "country",
    "couple", "course", "cousin", "cover", "coyote", "crack", "cradle", "craft",
    "crane", "crash", "crater", "crawl", "crazy", "cream", "credit", "creek",
    "cricket", "crime", "crisp", "critic", "crop", "cross", "crouch", "crowd",
    "crucial", "cruel", "cruise", "crumble", "crush", "cry", "crystal", "cube",
    "culture", "cup", "cupboard", "curious", "current", "curtain", "curve", "cushion",
    "custom", "cycle", "dad", "damage", "damp", "dance", "danger", "daring",
    "dash", "daughter", "dawn", "day", "deal", "debate", "debris", "decade",
    "december", "decide", "decline", "decorate", "decrease", "deer", "defense", "define",
    "defy", "degree", "delay", "deliver", "demand", "demise", "denial", "dentist",
    "deny", "depart", "depend", "deposit", "depth", "deputy", "derive", "describe",
    "desert", "design", "desk", "despair", "destroy", "detail", "detect", "develop",
    "device", "devote", "diagram", "dial", "diamond", "diary", "diesel", "diet",
    "differ", "digital", "dignity", "dilemma", "dinner", "dinosaur", "direct", "dirt",
    "disagree", "discover", "disease", "dish", "dismiss", "disorder", "display", "distance",
    "divert", "divide", "divorce", "dizzy", "doctor", "document", "dog", "doll",
    "dolphin", "domain", "donate", "donkey", "donor", "door", "dose", "double",
    "dove", "draft", "dragon", "drama", "drastic", "draw", "dream", "dress",
    "drift", "drill", "drink", "drip", "drive", "drop", "drum", "dry",
    "duck", "dumb", "dune", "during", "dust", "dutch", "duty", "dwarf",
];

fn generate_random_passphrase() -> String {
    let mut rng = rand::thread_rng();
    let words: Vec<&str> = (0..8)
        .map(|_| {
            let idx: usize = rng.r#gen::<usize>() % WORDLIST.len();
            WORDLIST[idx]
        })
        .collect();
    words.join("-")
}

fn generate_keys_ui(passphrase: &str) {
    let document = doc();
    let email_panel = document.get_element_by_id("email-panel").unwrap();

    if passphrase.is_empty() || passphrase.len() < 12 {
        set_text("pubkey", if passphrase.is_empty() { "" } else { "Passphrase too short (minimum 12 characters)." });
        set_text("privkey", "");
        set_text("info", "");
        set_text("fingerprint", "");
        email_panel.class_list().add_1("d-none").unwrap();
        PUB_KEY.with(|k| *k.borrow_mut() = None);
        PRIV_KEY.with(|k| *k.borrow_mut() = None);
        PUB_PEM.with(|p| *p.borrow_mut() = String::new());
        return;
    }

    let (priv_key, pub_key) = generate_keypair(passphrase);

    let pub_pem = pub_key.to_public_key_pem(LineEnding::LF).unwrap();
    let priv_pem = priv_key.to_pkcs8_pem(LineEnding::LF).unwrap();

    let fp = fingerprint(&pub_key);
    let info = key_info(&priv_key);

    set_text("pubkey", &pub_pem);
    set_text("privkey", priv_pem.as_ref());
    set_text("info", &info);
    set_text("fingerprint", &fp);

    PUB_PEM.with(|p| *p.borrow_mut() = pub_pem);
    PUB_KEY.with(|k| *k.borrow_mut() = Some(pub_key));
    PRIV_KEY.with(|k| *k.borrow_mut() = Some(priv_key));
    email_panel.class_list().remove_1("d-none").unwrap();
}

/// Compose: encrypt with RECIPIENT's public key, sign with OUR private key,
/// attach OUR public key so they can reply.
fn send_message() {
    let recipient_pem = textarea_val("recipient-pubkey");
    let plaintext = textarea_val("plaintext");

    if recipient_pem.is_empty() {
        set_textarea("email-sent", "");
        set_text("send-info", "Paste the recipient's public key first.");
        return;
    }
    if plaintext.is_empty() {
        set_textarea("email-sent", "");
        set_text("send-info", "Write a message first.");
        return;
    }

    let recipient_key = match RsaPublicKey::from_public_key_pem(recipient_pem.trim()) {
        Ok(k) => k,
        Err(e) => {
            set_textarea("email-sent", "");
            set_text("send-info", &format!("Invalid recipient public key.\nMake sure it's a PEM-formatted key.\nDetails: {e}"));
            return;
        }
    };

    // Encrypt with recipient's key
    let raw = hybrid_encrypt(&recipient_key, plaintext.as_bytes());
    let encoded = BASE64_STANDARD.encode(&raw);

    // Sign with our key, attach our pubkey
    PRIV_KEY.with(|pk| {
        let priv_key = pk.borrow();
        let priv_key = priv_key.as_ref().unwrap();
        let sig = sign(priv_key, &raw);
        let sig_b64 = BASE64_STANDARD.encode(&sig);

        PUB_KEY.with(|k| {
            let our_pub = k.borrow();
            let our_pub = our_pub.as_ref().unwrap();
            let fp = fingerprint(our_pub);

            PUB_PEM.with(|p| {
                let pem = p.borrow();
                set_textarea("email-sent", &format_email(&encoded, &sig_b64, &pem, &fp));
            });
        });
    });

    let recipient_fp = fingerprint(&recipient_key);
    let rsa_key_len = KEY_BITS / 8;
    let aes_ct_len = raw.len() - rsa_key_len - AES_NONCE_LEN;
    let tag_len = 16;
    let info = format!(
        "Encrypted for recipient: {}\n\
         1. AES-256 key: {} bytes, GCM nonce: {} bytes\n\
         2. AES-GCM ciphertext: {} bytes ({}b data + {}b tag)\n\
         3. RSA OAEP-SHA256 encrypted AES key: {} bytes\n\
         4. Signed with RSA-PSS-SHA256\n\
         5. Your public key attached for reply\n\
         Total: {} bytes ({} base64)",
        recipient_fp,
        AES_KEY_LEN,
        AES_NONCE_LEN,
        aes_ct_len,
        aes_ct_len - tag_len,
        tag_len,
        rsa_key_len,
        raw.len(),
        encoded.len(),
    );
    set_text("send-info", &info);
}

/// Inbox: decrypt with OUR private key, verify signature with SENDER's public key.
fn process_received() {
    let input = textarea_val("email-received");
    if input.is_empty() {
        set_textarea("received-decrypted", "");
        set_textarea("received-pubkey", "");
        set_text("received-status", "");
        doc().get_element_by_id("reply-btn").unwrap().class_list().add_1("d-none").unwrap();
        return;
    }

    let parsed = match parse_email(&input) {
        Ok(v) => v,
        Err(e) => {
            set_textarea("received-decrypted", "");
            set_textarea("received-pubkey", "");
            set_text("received-status", &format!("Parse error:\n{e}"));
            return;
        }
    };

    set_textarea("received-pubkey", &parsed.pubkey);

    let sender_key = match RsaPublicKey::from_public_key_pem(&parsed.pubkey) {
        Ok(k) => k,
        Err(e) => {
            set_textarea("received-decrypted", "");
            set_text("received-status", &format!("The sender's public key could not be parsed.\nIt may be corrupted or in the wrong format.\nDetails: {e}"));
            return;
        }
    };

    let sender_fp = fingerprint(&sender_key);
    let mut status_lines = Vec::new();

    // Fingerprint check
    status_lines.push(format!("Sender fingerprint: {sender_fp}"));
    if let Some(claimed) = &parsed.fingerprint_claimed {
        if claimed == &sender_fp {
            status_lines.push("Fingerprint: MATCH".to_string());
        } else {
            status_lines.push(format!("Fingerprint: MISMATCH (claimed {claimed})"));
        }
    }

    // Decode ciphertext
    let ciphertext_raw = match BASE64_STANDARD.decode(parsed.ciphertext.trim()) {
        Ok(v) => v,
        Err(e) => {
            set_textarea("received-decrypted", "");
            set_text("received-status", &format!("Invalid ciphertext base64: {e}"));
            return;
        }
    };

    // Signature verification
    if let Some(sig_b64) = &parsed.signature {
        match BASE64_STANDARD.decode(sig_b64.trim()) {
            Ok(sig_bytes) => {
                match verify(&sender_key, &ciphertext_raw, &sig_bytes) {
                    Ok(()) => status_lines.push("Signature: VALID (RSA-PSS-SHA256)".to_string()),
                    Err(e) => status_lines.push(format!("Signature: INVALID ({e})")),
                }
            }
            Err(e) => status_lines.push(format!("Signature: could not decode ({e})")),
        }
    } else {
        status_lines.push("Signature: NONE (unsigned message)".to_string());
    }

    // Decrypt with our private key
    PRIV_KEY.with(|k| {
        let key = k.borrow();
        let Some(priv_key) = key.as_ref() else {
            set_textarea("received-decrypted", "No key generated yet");
            return;
        };

        match hybrid_decrypt(priv_key, &ciphertext_raw) {
            Ok(bytes) => if let Ok(s) = String::from_utf8(bytes) {
                set_textarea("received-decrypted", &s);
                status_lines.push(format!("Decryption: OK ({} bytes)", s.len()));
                // Enable reply: fill recipient pubkey with sender's key
                doc().get_element_by_id("reply-btn").unwrap().class_list().remove_1("d-none").unwrap();
            } else {
                set_textarea("received-decrypted", "(decrypted binary data)");
                status_lines.push("Decryption: OK (binary)".to_string());
            },
            Err(e) => {
                set_textarea("received-decrypted", "");
                status_lines.push(format!("Decryption: FAILED\n{e}"));
            }
        }
    });

    set_text("received-status", &status_lines.join("\n"));
}

/// Reply: copy sender's pubkey into the recipient field so user can compose a reply.
fn reply_to_sender() {
    let sender_pem = textarea_val("received-pubkey");
    set_textarea("recipient-pubkey", &sender_pem);
    set_textarea("plaintext", "");
    set_textarea("email-sent", "");
    set_text("send-info", "Recipient set to sender's public key. Write your reply above.");
}

#[allow(clippy::missing_panics_doc)]
#[wasm_bindgen(start)]
pub fn main() {
    let document = doc();

    let input = document
        .get_element_by_id("input")
        .unwrap()
        .dyn_into::<HtmlInputElement>()
        .unwrap();

    let cb_enter = Closure::wrap(Box::new(move |e: KeyboardEvent| {
        if e.key() == "Enter" {
            let target: HtmlInputElement = e.target().unwrap().dyn_into().unwrap();
            generate_keys_ui(&target.value());
        }
    }) as Box<dyn FnMut(_)>);
    input
        .add_event_listener_with_callback("keydown", cb_enter.as_ref().unchecked_ref())
        .unwrap();
    cb_enter.forget();

    let cb_btn = Closure::wrap(Box::new(move |_: Event| {
        let input: HtmlInputElement = doc()
            .get_element_by_id("input")
            .unwrap()
            .dyn_into()
            .unwrap();
        generate_keys_ui(&input.value());
    }) as Box<dyn FnMut(_)>);
    document
        .get_element_by_id("compute")
        .unwrap()
        .add_event_listener_with_callback("click", cb_btn.as_ref().unchecked_ref())
        .unwrap();
    cb_btn.forget();

    let cb_random = Closure::wrap(Box::new(move |_: Event| {
        let passphrase = generate_random_passphrase();
        let input: HtmlInputElement = doc()
            .get_element_by_id("input")
            .unwrap()
            .dyn_into()
            .unwrap();
        input.set_value(&passphrase);
        // Show it so user can save it
        input.set_type("text");
        generate_keys_ui(&passphrase);
    }) as Box<dyn FnMut(_)>);
    document
        .get_element_by_id("compute-random")
        .unwrap()
        .add_event_listener_with_callback("click", cb_random.as_ref().unchecked_ref())
        .unwrap();
    cb_random.forget();

    let cb_send = Closure::wrap(Box::new(move |_: Event| {
        send_message();
    }) as Box<dyn FnMut(_)>);
    document
        .get_element_by_id("send-btn")
        .unwrap()
        .add_event_listener_with_callback("click", cb_send.as_ref().unchecked_ref())
        .unwrap();
    cb_send.forget();

    let cb_copy_sent = Closure::wrap(Box::new(move |_: Event| {
        let text = textarea_val("email-sent");
        let clipboard = web_sys::window().unwrap().navigator().clipboard();
        let _ = clipboard.write_text(&text);
    }) as Box<dyn FnMut(_)>);
    document
        .get_element_by_id("copy-sent-btn")
        .unwrap()
        .add_event_listener_with_callback("click", cb_copy_sent.as_ref().unchecked_ref())
        .unwrap();
    cb_copy_sent.forget();

    let cb_process = Closure::wrap(Box::new(move |_: Event| {
        process_received();
    }) as Box<dyn FnMut(_)>);
    document
        .get_element_by_id("process-received-btn")
        .unwrap()
        .add_event_listener_with_callback("click", cb_process.as_ref().unchecked_ref())
        .unwrap();
    cb_process.forget();

    let cb_reply = Closure::wrap(Box::new(move |_: Event| {
        reply_to_sender();
    }) as Box<dyn FnMut(_)>);
    document
        .get_element_by_id("reply-btn")
        .unwrap()
        .add_event_listener_with_callback("click", cb_reply.as_ref().unchecked_ref())
        .unwrap();
    cb_reply.forget();

    // Show random example passphrase on load
    let example: Vec<&str> = {
        let mut rng = rand::thread_rng();
        (0..6).map(|_| WORDLIST[rng.r#gen::<usize>() % WORDLIST.len()]).collect()
    };
    set_text("example-passphrase", &example.join(" "));
}
