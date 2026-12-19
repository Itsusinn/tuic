use figment::providers::Format;
use serde::de::DeserializeOwned;

pub(super) struct Json5;

impl Format for Json5 {
	type Error = json5::Error;

	const NAME: &'static str = "JSON5";

	fn from_str<T: DeserializeOwned>(input: &str) -> Result<T, Self::Error> {
		json5::from_str(input)
	}
}
