//! Where a fallback may send the operator's session.
//!
//! A mapping is a file of the repository, and a delivery that reads one starts
//! a client holding the operator's credential. A person who types `safix sync`
//! asked for that; a person who types `safix run` in a clone did not. So a
//! host the declaration names is contacted only when the operator named the
//! same one outside the repository, in the variable the client itself reads,
//! and a client whose own configuration lies inside the repository is not
//! started: such a file can name a host, or a program the client runs.
//!
//! [`settle`] answers for every store a delivery may reach before the first of
//! them is opened, so a refused run has started no client.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use super::fallback::Wanted;
use crate::error::{Error, Result};
use crate::foreign::canonical;
use crate::pass::expanded;
use crate::target_report::{StoreDeclared, StoreTarget};
use crate::workspace::Workspace;

/// The setting in which a declaration names a host, and the variables its
/// client reads one from, the client's first choice first.
fn declared_host(target: StoreTarget) -> Option<(&'static str, &'static [&'static str])> {
    Some(match target {
        StoreTarget::OpenBao => ("address", &["BAO_ADDR", "VAULT_ADDR"]),
        StoreTarget::HashicorpVault => ("address", &["VAULT_ADDR"]),
        StoreTarget::Setec => ("server", &["SETEC_SERVER"]),
        StoreTarget::AwsSecretsManager => (
            "endpoint",
            &["AWS_ENDPOINT_URL_SECRETS_MANAGER", "AWS_ENDPOINT_URL"],
        ),
        StoreTarget::AwsParameterStore => {
            ("endpoint", &["AWS_ENDPOINT_URL_SSM", "AWS_ENDPOINT_URL"])
        }
        _ => return None,
    })
}

/// The settings a client writes into the vendor's host name.
fn host_label(target: StoreTarget) -> Option<&'static str> {
    Some(match target {
        StoreTarget::AwsSecretsManager | StoreTarget::AwsParameterStore => "region",
        StoreTarget::GoogleSecretManager => "location",
        StoreTarget::AzureKeyVault => "vault",
        _ => return None,
    })
}

/// The variables naming the files a client reads its hosts, its helper
/// programs or its accounts from.
fn configuration(target: StoreTarget) -> &'static [&'static str] {
    match target {
        StoreTarget::Kubernetes => &["KUBECONFIG"],
        StoreTarget::OpenBao => &["BAO_CONFIG_PATH", "VAULT_CONFIG_PATH"],
        StoreTarget::HashicorpVault => &["VAULT_CONFIG_PATH"],
        StoreTarget::AwsSecretsManager | StoreTarget::AwsParameterStore => {
            &["AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"]
        }
        StoreTarget::GoogleSecretManager => &["CLOUDSDK_CONFIG"],
        StoreTarget::AzureKeyVault => &["AZURE_CONFIG_DIR"],
        StoreTarget::Doppler => &["DOPPLER_CONFIG_DIR"],
        _ => &[],
    }
}

fn nonempty(variable: &str) -> Option<OsString> {
    std::env::var_os(variable).filter(|value| !value.is_empty())
}

/// Refuse the delivery unless every store `wanted` may reach is one the
/// operator chose.
///
/// # Errors
///
/// [`Error::FallbackServerUnconfirmed`] for a declared host the operator's
/// environment does not name, [`Error::FallbackConfigInRepository`] for a
/// client configured from inside the repository, and
/// [`Error::StoreDeclarationUnreadable`] for a declared word its client would
/// read as an option or as part of a host name.
pub(super) fn settle(workspace: &Workspace, wanted: &[Wanted<'_>]) -> Result<()> {
    for entry in wanted {
        for store in entry.fallback {
            let Some(target) = StoreTarget::of(&store.target) else {
                continue;
            };
            let Some(declared) = workspace.stores()?.get(target.word()) else {
                continue;
            };
            well_formed(target, declared, &store.mapping)?;
            confirmed(target, declared, entry.name, &store.mapping)?;
            outside(workspace, target, entry.name, &store.mapping)?;
        }
    }
    Ok(())
}

fn setting<'d>(declared: &'d StoreDeclared, name: &str) -> Option<&'d str> {
    declared.settings.get(name).and_then(Value::as_str)
}

fn well_formed(target: StoreTarget, declared: &StoreDeclared, mapping: &str) -> Result<()> {
    let unreadable = |mapping: Option<&str>, cause: String| Error::StoreDeclarationUnreadable {
        option: target.option(),
        mapping: mapping.map(str::to_owned),
        cause,
    };
    if let Some(name) = host_label(target)
        && let Some(value) = setting(declared, name)
        && !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(unreadable(
            None,
            format!(
                "{name} is '{value}', which is not made of letters, digits and hyphens, and it \
                 becomes part of the host the client contacts"
            ),
        ));
    }
    let side = declared
        .mappings
        .iter()
        .find(|declared| declared.id == mapping)
        .map(|declared| &declared.store);
    for (whose, record) in [(None, Some(&declared.settings)), (Some(mapping), side)] {
        let Some(record) = record.and_then(Value::as_object) else {
            continue;
        };
        if let Some((name, value)) = record
            .iter()
            .filter_map(|(name, value)| Some((name, value.as_str()?)))
            .find(|(_, value)| value.starts_with('-'))
        {
            return Err(unreadable(
                whose,
                format!("{name} is '{value}', which the client would read as an option"),
            ));
        }
    }
    Ok(())
}

fn confirmed(
    target: StoreTarget,
    declared: &StoreDeclared,
    entry: &str,
    mapping: &str,
) -> Result<()> {
    let Some((name, variables)) = declared_host(target) else {
        return Ok(());
    };
    let Some(server) = setting(declared, name) else {
        return Ok(());
    };
    // The first one present, set to nothing or not: a client that finds it
    // empty does not go on to the next.
    let named = variables
        .iter()
        .find_map(|variable| Some((*variable, std::env::var_os(variable)?)))
        .filter(|(_, value)| !value.is_empty());
    let same = named
        .as_ref()
        .and_then(|(_, value)| value.to_str())
        .is_some_and(|value| normalised(value) == normalised(server));
    if same {
        return Ok(());
    }
    Err(Error::FallbackServerUnconfirmed {
        entry: entry.to_owned(),
        store: target.word(),
        mapping: mapping.to_owned(),
        server: server.to_owned(),
        variable: named
            .as_ref()
            .map(|(variable, _)| *variable)
            .or_else(|| variables.first().copied())
            .unwrap_or_default(),
        set: named.is_some(),
    })
}

/// An address with the spellings that change nothing removed: the case of the
/// scheme and the host, the scheme's own port, and a closing slash.
///
/// Everything else is compared as written, so two addresses a client could
/// read differently are two addresses.
fn normalised(address: &str) -> String {
    let Some((scheme, rest)) = address.split_once("://") else {
        return address.to_owned();
    };
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = rest.split_at(rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len()));
    let path = path.strip_suffix('/').unwrap_or(path);
    if authority.contains('@') {
        return format!("{scheme}://{authority}{path}");
    }
    let port = match scheme.as_str() {
        "https" => ":443",
        "http" => ":80",
        _ => "",
    };
    let host = authority.strip_suffix(port).unwrap_or(authority);
    format!("{scheme}://{}{path}", host.to_ascii_lowercase())
}

fn outside(workspace: &Workspace, target: StoreTarget, entry: &str, mapping: &str) -> Result<()> {
    let refused = |origin: String, path: &Path| Error::FallbackConfigInRepository {
        entry: entry.to_owned(),
        store: target.word(),
        mapping: mapping.to_owned(),
        origin,
        path: path.display().to_string(),
    };
    for variable in configuration(target) {
        let Some(value) = nonempty(variable) else {
            continue;
        };
        let paths: Vec<PathBuf> = if *variable == "KUBECONFIG" {
            std::env::split_paths(&value).collect()
        } else {
            vec![PathBuf::from(value)]
        };
        for path in paths {
            let path = match path.to_str() {
                Some(text) => expanded(text),
                None => path,
            };
            if !path.as_os_str().is_empty() && inside(workspace, &path) {
                return Err(refused((*variable).to_owned(), &path));
            }
        }
    }
    if target == StoreTarget::AzureKeyVault
        && let Some(path) = local_azure_configuration(workspace)
    {
        return Err(refused(String::from("the working directory"), &path));
    }
    Ok(())
}

/// The configuration `az` finds by walking up from the working directory,
/// where that is a file of the repository.
fn local_azure_configuration(workspace: &Workspace) -> Option<PathBuf> {
    let named = nonempty("AZURE_CONFIG_DIR").map(PathBuf::from);
    let directory = named
        .as_deref()
        .and_then(Path::file_name)
        .unwrap_or_else(|| ".azure".as_ref());
    std::env::current_dir()
        .ok()?
        .ancestors()
        .map(|parent| parent.join(directory).join("config"))
        .find(|path| path.is_file() && inside(workspace, path))
}

/// Whether the repository or its vault holds a path, or a link the path goes
/// through.
fn inside(workspace: &Workspace, path: &Path) -> bool {
    let written = folded(&std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()));
    let resolved = canonical(path);
    [workspace.root(), workspace.vault_root()]
        .into_iter()
        .any(|root| {
            let real = canonical(root);
            written.starts_with(root) || written.starts_with(&real) || resolved.starts_with(&real)
        })
}

/// A path with `.` and `..` resolved by its text alone.
fn folded(path: &Path) -> PathBuf {
    let mut folded = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                folded.pop();
            }
            other => folded.push(other),
        }
    }
    folded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_compared_without_the_spellings_that_change_nothing() {
        for (left, right) in [
            ("https://bao.example.com", "HTTPS://Bao.Example.COM:443/"),
            ("http://127.0.0.1", "http://127.0.0.1:80"),
            ("https://[2001:DB8::1]:8200/", "https://[2001:db8::1]:8200"),
            ("https://proxy/bao", "https://PROXY/bao/"),
        ] {
            assert_eq!(normalised(left), normalised(right));
        }
        for (left, right) in [
            ("https://bao.example.com", "http://bao.example.com"),
            ("https://bao.example.com", "https://bao.example.com:80"),
            ("https://bao.example.com", "https://bao.example.com:8443"),
            (
                "https://bao.example.com",
                "https://bao.example.com@evil.test",
            ),
            (
                "https://bao.example.com",
                "https://bao.example.com.evil.test",
            ),
            (
                "https://bao.example.com",
                "https://evil.test#bao.example.com",
            ),
            (
                "https://bao.example.com",
                "https://evil.test\\bao.example.com",
            ),
            ("https://proxy/bao", "https://proxy/BAO"),
            ("https://A@host", "https://a@host"),
        ] {
            assert_ne!(normalised(left), normalised(right));
        }
    }

    #[test]
    fn a_path_is_folded_by_its_text() {
        assert_eq!(folded(Path::new("/a/b/../c/./d")), Path::new("/a/c/d"));
        assert_eq!(folded(Path::new("/../a")), Path::new("/a"));
    }
}
