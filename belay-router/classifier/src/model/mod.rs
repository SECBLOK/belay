//! belay-1 model classifier (TECH_SPEC §5.3), a port of the model repo's verdict path.
//!
//! * feature `model-core`: the pure post-model pipeline (BIO decode, thresholds, `drop_labels`,
//!   policy, the explicit-evidence layer and the Stage-0 view), no ONNX dependency;
//! * feature `classifier-onnx`: tokenizer + ONNX Runtime inference ([`ModelClassifier`]).

pub mod decode;
pub mod evidence;
pub mod identity;
pub mod normalize;
pub mod policy;
pub mod stage0;
pub mod types;

#[cfg(feature = "classifier-onnx")]
pub mod cache;
#[cfg(feature = "classifier-onnx")]
mod runtime;
#[cfg(feature = "classifier-onnx")]
pub mod ocr;
#[cfg(feature = "classifier-onnx")]
mod ocr_image;
#[cfg(feature = "classifier-onnx")]
pub use runtime::{onnx_runtime_available, Analysis, Device, ModelClassifier};

#[cfg(all(test, feature = "classifier-onnx"))]
mod tests {
    use super::*;
    use crate::ClassifyError;

    #[test]
    fn missing_model_dir_fails_closed() {
        assert!(matches!(ModelClassifier::load("/nonexistent"), Err(ClassifyError::ModelUnavailable(_))));
    }
}
