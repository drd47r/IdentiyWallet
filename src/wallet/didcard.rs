use ssi::dids::AnyDidMethod;
use ssi::prelude::*;
use ssi_dids::DIDEthr;

/// DID identity card shown to the agent.
///
/// For `did:key` / `did:jwk`, `did` is derived from the key and the document is
/// resolved from the method. For `did:web`, the DID is supplied and the document
/// is a local overlay that attaches the wallet public key. `label` and other
/// patches remain local only.
#[derive(Debug, Clone)]
pub struct DidCard {
    pub did: ssi::dids::DIDBuf,
    pub document: ssi::dids::Document,
    pub label: Option<String>,
}

impl DidCard {
    pub async fn new(did: ssi::dids::DIDBuf, jwk: Option<ssi_jwk::JWK>) -> Self {
        let didm = did.method_name();
        match didm {
            "web" => {
                let mut doc = ssi_dids::Document::new(did.clone());
                let key_id = ssi_dids::DIDURLBuf::new(format!("{did}#key-1").into_bytes()).unwrap();

                // Only attach `publicKeyJwk` when a key is supplied; emitting
                // `"publicKeyJwk": null` would produce an invalid document.
                let props = match jwk {
                    Some(jwk) => serde_json::json!({ "publicKeyJwk": jwk.to_public() }),
                    None => serde_json::json!({}),
                };
                let vm = ssi_dids_core::document::DIDVerificationMethod {
                    id: key_id.clone(),
                    type_: "JsonWebKey2020".to_string(),
                    controller: did.clone(),
                    properties: serde_json::from_value(props).unwrap(),
                };
                doc.verification_method.push(vm);

                // Bind `#key-1` to authentication and assertionMethod so the
                // generated document is usable for auth JWS and VC signing.
                let reference: ssi_dids_core::document::verification_method::ValueOrReference =
                    key_id.into();
                doc.verification_relationships
                    .authentication
                    .push(reference.clone());
                doc.verification_relationships
                    .assertion_method
                    .push(reference);

                Self {
                    did,
                    document: doc,
                    label: None,
                }
            }
            "ethr" => {
                let did_doc = DIDEthr.resolve(&did).await.unwrap().document;
                Self {
                    did,
                    document: did_doc.into_document(),
                    label: None,
                }
            }
            _ => {
                let resolver = AnyDidMethod::default();
                let did_doc = resolver.resolve(&did).await.unwrap().document;
                Self {
                    did,
                    document: did_doc.into_document(),
                    label: None,
                }
            }
        }
    }
}

/// Local-only patches to a [DidCard]. Does not rotate the DID.
#[derive(Debug, Clone, Default)]
pub struct DidCardUpdate {
    pub label: Option<String>,
    pub also_known_as: Option<Vec<String>>,
    pub services: Option<Vec<ssi::dids::document::Service>>,
}

/// Requests a system / agent can send the wallet.
#[derive(Debug, Clone)]
pub enum DidRequest {
    ResolveDid {
        didbuff: Option<String>,
    },
    Authenticate {
        challenge: String,
        domain: Option<String>,
    },
    SignClaims {
        claims: serde_json::Value,
    },
}

#[derive(Debug, Clone)]
pub enum DidResponse {
    Document(ssi::dids::Document),
    Jws(ssi::claims::JwsBuf),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_web_card_document_structure() {
        let did =
            ssi_dids::DIDBuf::from_string("did:web:example.com:user:alice".to_string()).unwrap();
        // `None` key: still a valid document, with no `publicKeyJwk: null`.
        let card = DidCard::new(did, None).await;
        let value = serde_json::to_value(&card.document).unwrap();

        assert_eq!(value["id"], "did:web:example.com:user:alice");
        let vms = value["verificationMethod"].as_array().unwrap();
        assert_eq!(vms.len(), 1);
        assert_eq!(vms[0]["id"], "did:web:example.com:user:alice#key-1");
        assert_eq!(vms[0]["type"], "JsonWebKey2020");
        assert!(vms[0].get("publicKeyJwk").is_none());
        assert_eq!(
            value["authentication"][0],
            "did:web:example.com:user:alice#key-1"
        );
        assert_eq!(
            value["assertionMethod"][0],
            "did:web:example.com:user:alice#key-1"
        );
    }

    #[tokio::test]
    async fn test_ethr_card_document_structure() {
        let did = ssi_dids::DIDBuf::from_string(
            "did:ethr:0x9125A9f5edf3C373396Be743b41F14B7F0e29aa5".to_string(),
        )
        .unwrap();
        // `None` key: still a valid document, with no `publicKeyJwk: null`.
        let card = DidCard::new(did, None).await;
        let value = serde_json::to_value(&card.document).unwrap();
        print!("{:#?}", value);
    }
}
