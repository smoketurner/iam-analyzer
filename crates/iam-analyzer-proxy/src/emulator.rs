//! Where AWS Emulator keeps the files a client needs to reach it.

use std::path::{Path, PathBuf};

use crate::error::ProxyError;

/// The directory a running AWS Emulator writes its certificate authority
/// and credentials to.
///
/// > When the emulator starts, it generates a new access key ID and secret
/// > access key. It writes them, a config file for your SDK, and its
/// > certificate (ca.pem, and truststore.p12 for Java) to a subdirectory of
/// > ~/.aws/emulator/ named for its port, for example
/// > ~/.aws/emulator/9297/. The keys work only with this run of the
/// > emulator.
///
/// > To turn off signature checks, start the emulator with --auth off
/// > (-a off). The emulator then serves every request and doesn't write the
/// > emulator_credentials file.
///
/// <https://docs.aws.amazon.com/emulator/latest/userguide/point-sdk-to-emulator.html>
///
/// > The emulator stops cleanly and deletes the files that it created in
/// > ~/.aws/emulator/\<port\>/.
///
/// <https://docs.aws.amazon.com/emulator/latest/userguide/getting-started-linux.html>
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmulatorFiles {
    dir: PathBuf,
}

impl EmulatorFiles {
    /// The files of the emulator serving `upstream`, under the current
    /// user's home directory.
    pub fn locate(upstream: &str) -> Result<Self, ProxyError> {
        let home = std::env::home_dir().ok_or_else(|| {
            ProxyError::Setup(
                "upstream_emulator is set but the home directory is unknown; \
                 set upstream_ca_bundle and upstream_credentials instead"
                    .to_string(),
            )
        })?;
        Self::locate_in(upstream, &home)
    }

    /// The files of an emulator that `upstream` appears to be, under the
    /// current user's home directory, or `None` when it does not look like
    /// one.
    pub fn detect(upstream: &str) -> Option<Self> {
        Self::detect_in(upstream, &std::env::home_dir()?)
    }

    /// The files of an emulator that `upstream` appears to be, under `home`.
    ///
    /// ASSUMPTION, not something AWS documents as a test: an `https`
    /// upstream on a loopback address whose port has a directory under
    /// `~/.aws/emulator/` is taken to be the emulator that wrote the
    /// directory. The emulator serves HTTPS and removes the directory when
    /// it stops (quoted on [`EmulatorFiles`]), so the directory is there
    /// while an emulator is on that port.
    pub fn detect_in(upstream: &str, home: &Path) -> Option<Self> {
        let url = reqwest::Url::parse(upstream).ok()?;
        let loopback = match url.host()? {
            url::Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
            url::Host::Ipv4(address) => address.is_loopback(),
            url::Host::Ipv6(address) => address.is_loopback(),
        };
        if url.scheme() != "https" || !loopback {
            return None;
        }
        Self::locate_in(upstream, home).ok()
    }

    /// The files of the emulator serving `upstream`, under `home`.
    ///
    /// The emulator's directory is named after its port, so `upstream` has
    /// to name the port. The directory only exists while the emulator runs.
    pub fn locate_in(upstream: &str, home: &Path) -> Result<Self, ProxyError> {
        let port = reqwest::Url::parse(upstream)
            .ok()
            .and_then(|url| url.port())
            .ok_or_else(|| {
                ProxyError::Setup(format!(
                    "upstream_emulator is set but upstream '{upstream}' names no port; \
                     write the emulator's port, as in https://127.0.0.1:9297"
                ))
            })?;
        let dir = home.join(".aws").join("emulator").join(port.to_string());
        if !dir.is_dir() {
            return Err(ProxyError::Setup(format!(
                "upstream_emulator is set but {} does not exist; \
                 start AWS Emulator on port {port} before the proxy",
                dir.display()
            )));
        }
        Ok(Self { dir })
    }

    /// The emulator's certificate authority, `ca.pem`.
    pub fn ca_bundle(&self) -> PathBuf {
        self.dir.join("ca.pem")
    }

    /// The emulator's shared credentials file, `emulator_credentials`, or
    /// `None` when the emulator did not write one: it runs with
    /// `--auth off` and checks no signatures.
    pub fn credentials(&self) -> Option<PathBuf> {
        let path = self.dir.join("emulator_credentials");
        path.is_file().then_some(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A home directory holding an emulator directory for `port`.
    struct Home(PathBuf);

    impl Home {
        fn with_emulator(name: &str, port: u16) -> Self {
            let home = std::env::temp_dir()
                .join(format!("iam-analyzer-proxy-{name}-{}", std::process::id()));
            std::fs::create_dir_all(home.join(".aws/emulator").join(port.to_string())).unwrap();
            Self(home)
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn files_are_in_the_directory_named_after_the_upstream_port() {
        let home = Home::with_emulator("located", 9297);
        let files = EmulatorFiles::locate_in("https://127.0.0.1:9297", &home.0).unwrap();
        let dir = home.0.join(".aws/emulator/9297");
        assert_eq!(files.ca_bundle(), dir.join("ca.pem"));
        assert_eq!(files.credentials(), None, "no file: --auth off");

        std::fs::write(dir.join("emulator_credentials"), "[default]\n").unwrap();
        assert_eq!(files.credentials(), Some(dir.join("emulator_credentials")));
    }

    #[test]
    fn a_loopback_https_upstream_with_a_directory_is_detected() {
        let home = Home::with_emulator("detected", 9297);
        for upstream in [
            "https://127.0.0.1:9297",
            "https://localhost:9297",
            "https://[::1]:9297",
        ] {
            assert!(
                EmulatorFiles::detect_in(upstream, &home.0).is_some(),
                "{upstream}"
            );
        }
    }

    #[test]
    fn other_upstreams_are_not_taken_for_the_emulator() {
        let home = Home::with_emulator("not-detected", 9297);
        for upstream in [
            "http://127.0.0.1:9297",    // the emulator serves HTTPS
            "https://example.com:9297", // not this machine
            "https://127.0.0.1:9298",   // no directory for the port
            "https://127.0.0.1",        // no port
        ] {
            assert_eq!(
                EmulatorFiles::detect_in(upstream, &home.0),
                None,
                "{upstream}"
            );
        }
    }

    #[test]
    fn an_upstream_without_a_port_is_refused() {
        let home = Home::with_emulator("no-port", 443);
        let error = EmulatorFiles::locate_in("https://localhost", &home.0).unwrap_err();
        assert!(error.to_string().contains("names no port"), "{error}");
    }

    #[test]
    fn a_missing_directory_says_to_start_the_emulator() {
        let home = Home::with_emulator("not-running", 9297);
        let error = EmulatorFiles::locate_in("https://127.0.0.1:9300", &home.0).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("start AWS Emulator on port 9300"),
            "{error}"
        );
    }
}
