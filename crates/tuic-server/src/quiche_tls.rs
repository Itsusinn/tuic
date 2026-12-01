//! Quiche loads its initial certificate and private key from a per-instance staging directory.
//! On Windows, configure the server's temporary directory with an inheritable ACL that
//! restricts access to the service account and trusted administrators.

use std::{path::PathBuf, time::Duration};

use eyre::Context;
use tokio_util::sync::CancellationToken;
use wind_core::AppContext;
use wind_tuic::quiche::CertStore;

use crate::{
	cert_renewal,
	config::{CertificateSource, TlsConfig},
};

/// Only a successfully provisioned ACME source can schedule renewal.
struct AcmeRenewal {
	hostname: String,
	email: Option<String>,
	cert: PathBuf,
	key: PathBuf,
	staging: bool,
}

impl AcmeRenewal {
	async fn provision(tls: &TlsConfig) -> eyre::Result<Self> {
		let source = Self {
			hostname: tls.hostname.clone(),
			email: (!tls.acme_email.is_empty()).then(|| tls.acme_email.clone()),
			cert: tls.certificate.clone(),
			key: tls.private_key.clone(),
			staging: tls.acme_staging,
		};
		source.ensure().await.inspect_err(|e| {
			tracing::error!("[acme] failed to provision certificate for {}: {e:#}", source.hostname);
		})?;
		tracing::info!("[acme] certificate provisioned for {}", source.hostname);
		Ok(source)
	}

	async fn ensure(&self) -> eyre::Result<()> {
		wind_acme::http01::ensure_acme_cert(&self.hostname, self.email.as_deref(), &self.cert, &self.key, self.staging).await
	}

	async fn run(self, store: CertStore, cancel: CancellationToken) {
		cert_renewal::run(cancel, Duration::from_secs(12 * 60 * 60), || async {
			self.ensure().await?;
			cert_renewal::reload(&store, &self.cert, &self.key).await
		})
		.await;
	}
}

pub(super) struct StagedQuicheTls {
	dir: StagedCertDir,
	store: CertStore,
	renewal: Option<AcmeRenewal>,
}

impl StagedQuicheTls {
	pub(super) async fn prepare(tls: &TlsConfig) -> eyre::Result<Self> {
		let source = tls.certificate_source();
		let renewal = match source {
			CertificateSource::Acme => Some(AcmeRenewal::provision(tls).await?),
			CertificateSource::Files | CertificateSource::SelfSigned => None,
		};
		let dir = StagedCertDir::create(quiche_cert_dir())?;
		let quiche_cert_path = dir.cert_path();
		let quiche_key_path = dir.key_path();
		let cert_path = &tls.certificate;
		let key_path = &tls.private_key;
		if source == CertificateSource::SelfSigned {
			let generated = rcgen::generate_simple_self_signed(vec![tls.hostname.clone()])
				.with_context(|| format!("quiche self-signed cert generation for {}", tls.hostname))?;
			write_private_file(&quiche_cert_path, generated.cert.pem().as_bytes())
				.with_context(|| format!("write quiche cert.pem to {}", quiche_cert_path.display()))?;
			write_private_file(&quiche_key_path, generated.signing_key.serialize_pem().as_bytes())
				.with_context(|| format!("write quiche key.pem to {}", quiche_key_path.display()))?;
		} else {
			// Create fresh staging files so their permissions are independent of the source files.
			let cert_bytes =
				std::fs::read(cert_path).with_context(|| format!("read TLS certificate {}", cert_path.display()))?;
			write_private_file(&quiche_cert_path, &cert_bytes).with_context(|| {
				format!(
					"write quiche cert from {} to {}",
					cert_path.display(),
					quiche_cert_path.display()
				)
			})?;
			let key_bytes = std::fs::read(key_path).with_context(|| format!("read TLS private key {}", key_path.display()))?;
			write_private_file(&quiche_key_path, &key_bytes).with_context(|| {
				format!(
					"write quiche key from {} to {}",
					key_path.display(),
					quiche_key_path.display()
				)
			})?;
		}

		let cert_pem =
			std::fs::read(&quiche_cert_path).with_context(|| format!("read quiche cert.pem {}", quiche_cert_path.display()))?;
		let key_pem =
			std::fs::read(&quiche_key_path).with_context(|| format!("read quiche key.pem {}", quiche_key_path.display()))?;
		let cert_store = CertStore::from_pem(&cert_pem, &key_pem).map_err(|e| eyre::eyre!("create quiche cert store: {e}"))?;

		let cert_store = if let Some(ech) = &tls.ech {
			let config = std::fs::read(&ech.config).wrap_err("read ECH config")?;
			let key = std::fs::read(&ech.private_key).wrap_err("read ECH private key")?;
			cert_store.with_ech_key(&config, &key)?
		} else {
			cert_store
		};


		Ok(Self {
			dir,
			store: cert_store,
			renewal,
		})
	}

	pub(super) fn activate(self, ctx: &AppContext) -> (String, String, CertStore) {
		let Self { dir, store, renewal } = self;
		let cert = dir.cert_path().to_string_lossy().into_owned();
		let key = dir.key_path().to_string_lossy().into_owned();
		let cancel = ctx.token.child_token();
		ctx.tasks.spawn(async move {
			cancel.cancelled().await;
			drop(dir);
		});
		if let Some(renewal) = renewal {
			ctx.tasks.spawn(renewal.run(store.clone(), ctx.token.child_token()));
		}
		(cert, key, store)
	}
}

struct StagedCertDir(std::path::PathBuf);

impl StagedCertDir {
	fn cert_path(&self) -> PathBuf {
		self.0.join("cert.pem")
	}

	fn key_path(&self) -> PathBuf {
		self.0.join("key.pem")
	}

	fn create(path: PathBuf) -> eyre::Result<Self> {
		create_private_dir(&path).with_context(|| format!("create quiche cert dir {}", path.display()))?;
		Ok(Self(path))
	}
}

impl Drop for StagedCertDir {
	fn drop(&mut self) {
		if let Err(error) = std::fs::remove_dir_all(&self.0) {
			if error.kind() != std::io::ErrorKind::NotFound {
				tracing::warn!("failed to remove quiche cert dir {}: {error}", self.0.display());
			}
		}
	}
}

// Quiche certificate staging (private on-disk key)

/// Directory that holds the PEM files the quiche backend loads at startup.
///
/// The name carries a fresh UUID so that two server instances (or two tests in
/// the same process) never stage their key material at the same path.
fn quiche_cert_dir() -> std::path::PathBuf {
	std::env::temp_dir().join(format!("tuic-server-quiche-{}", uuid::Uuid::new_v4()))
}

/// Create `dir` as a directory only its owner can enter (mode `0o700`).
///
/// Deliberately non-recursive and non-idempotent: an existing path is refused
/// instead of being reused, so the caller never adopts a directory it did not
/// create.
#[cfg(unix)]
fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
	use std::os::unix::fs::DirBuilderExt;

	std::fs::DirBuilder::new().mode(0o700).create(dir)
}

/// Create a new staging directory using the platform's default permissions.
/// The UUID prevents name collisions. On Windows, the directory inherits
/// its parent's ACL, which controls who can access the staged key.
#[cfg(not(unix))]
fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
	std::fs::create_dir(dir)
}

/// Write `contents` to a new file. Unix requests mode `0o600`. On Windows,
/// the file inherits permissions from the staging directory.
///
/// `create_new` refuses to follow an existing file or symlink at `path`, which
/// keeps a raced-in path from being overwritten through.
fn write_private_file(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
	use std::io::Write;

	let mut options = std::fs::OpenOptions::new();
	options.write(true).create_new(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode(0o600);
	}
	let mut file = options.open(path)?;
	file.write_all(contents)
}

#[cfg(test)]
mod tests {
	use std::fs;

	use super::*;

	#[tokio::test]
	async fn staged_files_transfer_to_the_running_context_only_on_activation() -> eyre::Result<()> {
		let tls = TlsConfig {
			self_sign: true,
			..Default::default()
		};
		let abandoned = StagedQuicheTls::prepare(&tls).await?;
		let dir = abandoned.dir.0.clone();
		drop(abandoned);
		assert!(!dir.exists());

		let staged = StagedQuicheTls::prepare(&tls).await?;
		let dir = staged.dir.0.clone();
		let ctx = AppContext::default();
		let (cert, key, _store) = staged.activate(&ctx);
		assert!(std::path::Path::new(&cert).is_file());
		assert!(std::path::Path::new(&key).is_file());
		ctx.token.cancel();
		ctx.tasks.close();
		tokio::time::timeout(Duration::from_secs(5), ctx.tasks.wait()).await?;
		assert!(!dir.exists());
		Ok(())
	}

	#[test]
	fn staged_certificate_directory_is_removed_on_error() -> eyre::Result<()> {
		let root = tempfile::tempdir()?;
		let path = root.path().join("staged");
		let attempt = || -> eyre::Result<()> {
			let _guard = StagedCertDir::create(path.clone())?;
			write_private_file(&path.join("cert.pem"), b"test")?;
			eyre::bail!("simulated key read failure")
		};
		assert!(attempt().is_err());
		assert!(!path.exists());
		Ok(())
	}

	#[test]
	fn quiche_cert_dir_is_unique_per_instance() {
		let first = quiche_cert_dir();
		let second = quiche_cert_dir();
		assert_ne!(first, second, "each server instance needs its own certificate directory");
		assert_eq!(first.parent(), Some(std::env::temp_dir().as_path()));
		assert!(
			first
				.file_name()
				.and_then(|name| name.to_str())
				.is_some_and(|name| name.starts_with("tuic-server-quiche-")),
			"unexpected certificate directory name: {}",
			first.display()
		);
	}

	#[test]
	fn create_private_dir_refuses_an_existing_path() {
		let root = tempfile::tempdir().unwrap();
		let dir = root.path().join("certs");
		create_private_dir(&dir).unwrap();
		assert!(dir.is_dir());

		let err = create_private_dir(&dir).expect_err("reusing an existing directory must fail");
		assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
	}

	#[test]
	fn write_private_file_refuses_to_clobber_existing_content() {
		let root = tempfile::tempdir().unwrap();
		let key = root.path().join("key.pem");
		write_private_file(&key, b"first").unwrap();

		let err = write_private_file(&key, b"second").expect_err("overwriting key material must fail");
		assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
		assert_eq!(fs::read(&key).unwrap(), b"first");
	}

	#[cfg(unix)]
	#[test]
	fn private_dir_and_key_are_owner_only() {
		use std::os::unix::fs::PermissionsExt;

		let root = tempfile::tempdir().unwrap();
		let dir = root.path().join("certs");
		create_private_dir(&dir).unwrap();
		let dir_mode = dir.metadata().unwrap().permissions().mode() & 0o777;
		assert_eq!(
			dir_mode, 0o700,
			"other users must not be able to enter the certificate directory"
		);

		let key = dir.join("key.pem");
		write_private_file(&key, b"secret").unwrap();
		let key_mode = key.metadata().unwrap().permissions().mode() & 0o777;
		assert_eq!(key_mode, 0o600, "other users must not be able to read the staged private key");
	}
}
