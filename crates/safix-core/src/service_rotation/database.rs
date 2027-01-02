//! The two database clients accept a connection file on an anonymous pipe.
use super::fail;
use crate::model::{Client, Database, Service, TypedKind};
use crate::typed::options::{self, Spec};
use crate::{Result, Secret};

impl Client {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Postgresql => "postgresql",
            Self::Mariadb => "mariadb",
        }
    }

    pub(super) fn tools(self, native: bool) -> Vec<String> {
        let names: &[&str] = match (self, native) {
            (Self::Postgresql, true) => &["psql"],
            (Self::Postgresql, false) => &["postgresql"],
            (Self::Mariadb, true) => &["mariadb", "openssl", "od", "tr"],
            (Self::Mariadb, false) => &["mariadb", "openssl", "coreutils"],
        };
        names.iter().map(|s| (*s).to_owned()).collect()
    }
}

fn identifier(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl Service {
    pub(crate) fn validate_builtin<'a>(
        &self,
        kind: Option<TypedKind>,
        options: &options::Options,
        mut files: impl ExactSizeIterator<Item = (Option<&'a str>, bool)>,
        external: bool,
    ) -> std::result::Result<(), &'static str> {
        if self.verify.is_some()
            || self.change.is_some()
            || self.create.is_some()
            || self.retire.is_some()
            || !self.runtime_inputs.is_empty()
            || self.network
            || external
        {
            return Err("choose generate.service.type or service scripts, not both");
        }
        let Some(db) = &self.database else {
            return Err("set generate.service.database for this client");
        };
        if kind != Some(TypedKind::Hex)
            || !matches!(
                options::spec(TypedKind::Hex, options),
                Ok(Spec::Hex { bytes: 16..=48 })
            )
        {
            return Err("a database service needs a hex generator with 16 to 48 random bytes");
        }
        let host = |s: &str, extra: &[u8]| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".:-".contains(&b) || extra.contains(&b))
        };
        if db.port == 0
            || !host(&db.host, b"")
            || !db.logins.iter().all(|s| identifier(s))
            || !match self.client {
                Some(Client::Postgresql) => {
                    db.account.is_none() && db.name.as_deref().is_none_or(identifier)
                }
                Some(Client::Mariadb) => {
                    db.name.is_none() && db.account.as_ref().is_some_and(|s| host(s, b"_%"))
                }
                None => false,
            }
        {
            return Err(
                "check generate.service.database host, port, lower-case login names and PostgreSQL name or MariaDB account host",
            );
        }
        if self.uses.len() != usize::from(db.administrator.is_some())
            || db
                .administrator
                .as_ref()
                .is_some_and(|a| !identifier(a) || db.logins.contains(a))
        {
            return Err("name a separate administrator with one password in generate.service.uses");
        }
        match db.logins.as_slice() {
            [_] if files.len() == 0 => Ok(()),
            [a, b]
                if a != b
                    && db.administrator.is_some()
                    && files.len() == 1
                    && files.next() == Some((Some("login"), true)) =>
            {
                Ok(())
            }
            _ => Err(
                "use one login, or two distinct logins with an administrator and an encrypted generate.files output named by role 'login'",
            ),
        }
    }
    pub(crate) fn overlaps(&self) -> bool {
        self.retire.is_some()
            || self
                .database
                .as_ref()
                .is_some_and(|db| db.logins.len() == 2)
    }
}

impl Database {
    pub(super) fn users(&self, old: &[Secret]) -> Result<(&str, &str)> {
        match (self.logins.as_slice(), old) {
            ([a], [_]) => Ok((a, a)),
            ([a, b], [_, current]) if current.expose() == a.as_bytes() => Ok((a, b)),
            ([a, b], [_, current]) if current.expose() == b.as_bytes() => Ok((b, a)),
            _ => Err(fail(
                "Store the current database password and, for a pair, one of the two declared login names.",
            )),
        }
    }
    pub(super) fn header(
        &self,
        client: Client,
        op: &str,
        old: &[Secret],
        new: &[Secret],
    ) -> Result<String> {
        let (first, second) = self.users(old)?;
        if new
            .get(1)
            .is_some_and(|user| user.expose() != second.as_bytes())
        {
            return Err(fail(
                "Restore the login pair used when preparing this credential.",
            ));
        }
        let mut challenge = [0; 32];
        crate::random::fill(&mut challenge)?;
        Ok(format!(
            "{}\0{op}\0{}\0{}\0{}\0{}\0{first}\0{second}\0{}\0{}\0",
            client.name(),
            self.host,
            self.port,
            self.name.as_deref().unwrap_or("postgres"),
            self.account.as_deref().unwrap_or_default(),
            self.administrator.as_deref().unwrap_or_default(),
            crate::base64::encode(&challenge)
        ))
    }
}
