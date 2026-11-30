//! Label space, mirrored from `model/belay_data/schema.py` (`belay-labels/1`).
//!
//! The Python schema is the single source of truth. When it changes, update
//! this table and bump [`SCHEMA_VERSION`] in the same commit.

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "belay-labels/1";

/// Document-level categories, in the schema's order (index = position in
/// [`crate::Verdict::categories`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Secret,
    Pii,
    Phi,
    Financial,
    CustomerData,
    Confidential,
}

impl Category {
    pub const ALL: [Category; 6] = [
        Category::Secret,
        Category::Pii,
        Category::Phi,
        Category::Financial,
        Category::CustomerData,
        Category::Confidential,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Secret => "secret",
            Category::Pii => "pii",
            Category::Phi => "phi",
            Category::Financial => "financial",
            Category::CustomerData => "customer_data",
            Category::Confidential => "confidential",
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

// Span label strings (schema.py SPAN_LABELS keys).
pub const SECRET_API_KEY: &str = "SECRET.API_KEY";
pub const SECRET_CLOUD_CREDENTIAL: &str = "SECRET.CLOUD_CREDENTIAL";
pub const SECRET_PRIVATE_KEY: &str = "SECRET.PRIVATE_KEY";
pub const SECRET_PASSWORD: &str = "SECRET.PASSWORD";
pub const SECRET_ACCESS_TOKEN: &str = "SECRET.ACCESS_TOKEN";
pub const SECRET_CONNECTION_STRING: &str = "SECRET.CONNECTION_STRING";
pub const PII_PERSON_NAME: &str = "PII.PERSON_NAME";
pub const PII_EMAIL: &str = "PII.EMAIL";
pub const PII_PHONE: &str = "PII.PHONE";
pub const PII_ADDRESS: &str = "PII.ADDRESS";
pub const PII_NATIONAL_ID: &str = "PII.NATIONAL_ID";
pub const PII_DATE_OF_BIRTH: &str = "PII.DATE_OF_BIRTH";
pub const PII_IP_ADDRESS: &str = "PII.IP_ADDRESS";
pub const PHI_MEDICAL_RECORD_NUMBER: &str = "PHI.MEDICAL_RECORD_NUMBER";
pub const PHI_HEALTH_CONDITION: &str = "PHI.HEALTH_CONDITION";
pub const PHI_MEDICATION: &str = "PHI.MEDICATION";
pub const PHI_HEALTH_PLAN_ID: &str = "PHI.HEALTH_PLAN_ID";
pub const FIN_CARD_NUMBER: &str = "FIN.CARD_NUMBER";
pub const FIN_CARD_SECURITY_CODE: &str = "FIN.CARD_SECURITY_CODE";
pub const FIN_BANK_ACCOUNT: &str = "FIN.BANK_ACCOUNT";
pub const FIN_IBAN: &str = "FIN.IBAN";
pub const FIN_ROUTING_NUMBER: &str = "FIN.ROUTING_NUMBER";

/// Every span label with its coarse category, in schema order.
pub const SPAN_LABELS: &[(&str, Category)] = &[
    (SECRET_API_KEY, Category::Secret),
    (SECRET_CLOUD_CREDENTIAL, Category::Secret),
    (SECRET_PRIVATE_KEY, Category::Secret),
    (SECRET_PASSWORD, Category::Secret),
    (SECRET_ACCESS_TOKEN, Category::Secret),
    (SECRET_CONNECTION_STRING, Category::Secret),
    (PII_PERSON_NAME, Category::Pii),
    (PII_EMAIL, Category::Pii),
    (PII_PHONE, Category::Pii),
    (PII_ADDRESS, Category::Pii),
    (PII_NATIONAL_ID, Category::Pii),
    (PII_DATE_OF_BIRTH, Category::Pii),
    (PII_IP_ADDRESS, Category::Pii),
    (PHI_MEDICAL_RECORD_NUMBER, Category::Phi),
    (PHI_HEALTH_CONDITION, Category::Phi),
    (PHI_MEDICATION, Category::Phi),
    (PHI_HEALTH_PLAN_ID, Category::Phi),
    (FIN_CARD_NUMBER, Category::Financial),
    (FIN_CARD_SECURITY_CODE, Category::Financial),
    (FIN_BANK_ACCOUNT, Category::Financial),
    (FIN_IBAN, Category::Financial),
    (FIN_ROUTING_NUMBER, Category::Financial),
];

/// Coarse category of a span label, or `None` for a label outside the schema.
pub fn category_of(label: &str) -> Option<Category> {
    SPAN_LABELS
        .iter()
        .find(|(l, _)| *l == label)
        .map(|(_, c)| *c)
}

/// BIO tag inventory for the token head (`O` + B-/I- per label), matching
/// `schema.py::bio_tags()`.
pub fn bio_tags() -> Vec<String> {
    let mut tags = vec!["O".to_string()];
    for (label, _) in SPAN_LABELS {
        tags.push(format!("B-{label}"));
        tags.push(format!("I-{label}"));
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bio_tag_count_matches_schema() {
        // 22 span labels x B/I + O = 45, the token head's output width.
        assert_eq!(SPAN_LABELS.len(), 22);
        assert_eq!(bio_tags().len(), 45);
    }

    #[test]
    fn category_lookup() {
        assert_eq!(category_of("SECRET.API_KEY"), Some(Category::Secret));
        assert_eq!(category_of("FIN.IBAN"), Some(Category::Financial));
        assert_eq!(category_of("NOPE"), None);
        assert_eq!(Category::CustomerData.as_str(), "customer_data");
        assert_eq!(Category::Confidential.index(), 5);
    }
}
