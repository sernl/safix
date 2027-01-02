//! Walk the typed declarations rather than matching strings in a document.
//! Every struct pattern is closed: a new field needs an explicit decision here.

use crate::declaration_file::{DeclarationFile, fleet, parse};
use crate::removeuser::{Request, refuse};
use crate::{Progress, Result, Workspace, delegation};
use toml_edit::{DocumentMut, Item, TableLike};

fn literal() -> crate::Error {
    refuse("Edit the named declaration by hand; it is not a literal table or list.")
}

fn table<'a>(mut item: &'a mut Item, path: &[&str]) -> Result<&'a mut dyn TableLike> {
    for name in path {
        item = item
            .as_table_like_mut()
            .and_then(|t| t.get_mut(name))
            .ok_or_else(literal)?;
    }
    item.as_table_like_mut().ok_or_else(literal)
}

fn remove(list: &mut Vec<String>, table: &mut dyn TableLike, key: &str, name: &str) -> Result<()> {
    if !list.iter().any(|x| x == name) {
        return Ok(());
    }
    list.retain(|x| x != name);
    let array = table
        .get_mut(key)
        .and_then(Item::as_array_mut)
        .ok_or_else(literal)?;
    array.retain(|value| value.as_str() != Some(name));
    Ok(())
}

struct Editor<'a> {
    ws: &'a Workspace,
    request: &'a Request<'a>,
    progress: &'a dyn Progress,
    file: &'a str,
    doc: DocumentMut,
}

impl Editor<'_> {
    fn report(&self, path: &str) {
        self.progress.write(&format!("  {}: {path}\n", self.file));
    }

    fn fleet(&mut self, fleet: &mut fleet::Fleet) -> Result<()> {
        let fleet::Fleet {
            machines,
            services,
            groups,
            organizations,
            silos: _,
            onboarding_hook: _,
            enroll_hook: _,
            extra_governed_files: _,
            vault: _,
        } = fleet;
        let name = self.request.name;
        for (group, fleet::Group { members }) in groups {
            if members.iter().any(|m| m == name) {
                self.report(&format!("groups.{group}.members"));
                delegation::over_group(self.ws, group)?.announce(self.progress);
                let t = table(self.doc.as_item_mut(), &["groups", group])?;
                remove(members, t, "members", name)?;
            }
        }
        for (
            org,
            fleet::Organization {
                managers,
                custody: _,
            },
        ) in organizations
        {
            if managers.iter().any(|m| m == name) {
                self.report(&format!("organizations.{org}.managers"));
                let t = table(self.doc.as_item_mut(), &["organizations", org])?;
                remove(managers, t, "managers", name)?;
                if managers.is_empty() {
                    let successor = self.request.owner()?;
                    managers.push(successor.to_owned());
                    t.get_mut("managers")
                        .and_then(Item::as_array_mut)
                        .ok_or_else(literal)?
                        .push(successor);
                }
            }
        }
        for (
            machine,
            fleet::Machine {
                recipient: _,
                recipient_note: _,
                pending: _,
                deploy_to: _,
                owner,
                tags: _,
                identity: _,
                installer: _,
                templates: _,
                converted_secrets: _,
            },
        ) in machines
        {
            self.owner("machines", machine, owner)?;
        }
        for (
            service,
            fleet::Service {
                machines: _,
                owner,
                user: _,
                group: _,
            },
        ) in services
        {
            self.owner("services", service, owner)?;
        }
        Ok(())
    }

    fn owner(&mut self, kind: &str, subject: &str, owner: &mut Option<String>) -> Result<()> {
        if owner.as_deref() == Some(self.request.name) {
            self.report(&format!("{kind}.{subject}.owner"));
            let next = self.request.owner()?;
            table(self.doc.as_item_mut(), &[kind, subject])?
                .insert("owner", toml_edit::value(next));
            *owner = Some(next.to_owned());
        }
        Ok(())
    }

    fn entry(&mut self, profile: &str, entry: &mut parse::Declaration) -> Result<bool> {
        let parse::Declaration {
            key,
            held_by,
            shared_with,
            carried_by,
            recoverable_by: _,
            derived_variable: _,
            variable: _,
            description: _,
            required: _,
            default: _,
            kind: _,
            generate: _,
            as_path: _,
            redact: _,
            prompt: _,
            stored: _,
            composed: _,
            encoding: _,
            extract: _,
            convert_from: _,
            shared: _,
            format: _,
            sops_key: _,
            rotation: _,
            expires: _,
            retirement: _,
            mode: _,
            path: _,
            owner: _,
            group: _,
            needed_for: _,
            accept_unencrypted_boot: _,
            delivery: _,
            intermediary: _,
            fallback: _,
            restart_units: _,
            reload_units: _,
        } = entry;
        let req = self.request;
        let held = held_by.as_deref() == Some(req.name);
        let carries = carried_by
            .as_ref()
            .is_some_and(|v| v.iter().any(|x| x == req.name));
        let granted = shared_with
            .as_ref()
            .is_some_and(|v| v.iter().any(|x| x == req.name));
        if !held && !carries && !granted {
            return Ok(false);
        }
        self.report(&format!("profiles.{profile}.{key}"));
        let discard =
            req.discard && (held || (carries && carried_by.as_ref().is_some_and(|v| v.len() == 1)));
        if discard {
            table(self.doc.as_item_mut(), &["profiles", profile])?.remove(key);
            return Ok(true);
        }
        let t = table(self.doc.as_item_mut(), &["profiles", profile, key])?;
        if held {
            let next = req.owner()?;
            t.insert("held_by", toml_edit::value(next));
            *held_by = Some(next.to_owned());
            if let Some(grants) = shared_with {
                remove(grants, t, "shared_with", next)?;
            }
        }
        if let Some(grants) = shared_with {
            remove(grants, t, "shared_with", req.name)?;
        }
        if carries && let Some(carriers) = carried_by {
            remove(carriers, t, "carried_by", req.name)?;
            if !req.discard {
                let next = req.owner()?;
                if !carriers.iter().any(|c| c == next) {
                    carriers.push(next.to_owned());
                    t.get_mut("carried_by")
                        .and_then(Item::as_array_mut)
                        .ok_or_else(literal)?
                        .push(next);
                }
            }
        }
        Ok(false)
    }

    fn edit(mut self, mut expected: DeclarationFile) -> Result<Option<String>> {
        let DeclarationFile {
            users,
            signing,
            fleet,
            profiles,
            file: _,
            project: _,
            storage: _,
            rotation: _,
            age_plugins: _,
            recovery_keys: _,
            scopes: _,
            stores: _,
            redacted_scopes: _,
        } = &mut expected;
        let name = self.request.name;
        if let Some(parse::User {
            recipient: _,
            signing_key,
            signing_directories: _,
            recipient_note: _,
            recovery,
            escrowed_to: _,
            managed_by: _,
            per_host: _,
            per_tag: _,
        }) = users.remove(name)
        {
            self.report(&format!("users.{name}"));
            if signing_key.is_some() {
                self.report(&format!("users.{name}.signing_key"));
            }
            for anchor in recovery.keys() {
                self.report(&format!("users.{name}.recovery_recipients.{anchor}"));
            }
            table(self.doc.as_item_mut(), &["users"])?.remove(name);
        }
        let parse::Signing {
            required: _,
            signers,
        } = signing;
        if signers.remove(name).is_some() {
            self.report(&format!("signing.signers.{name}"));
            table(self.doc.as_item_mut(), &["signing", "signers"])?.remove(name);
        }
        self.fleet(fleet)?;
        for (
            profile,
            parse::Profile {
                declarations,
                defaults: _,
            },
        ) in profiles
        {
            let mut discard = Vec::new();
            for (id, entry) in &mut *declarations {
                if self.entry(profile, entry)? {
                    discard.push(id.clone());
                }
            }
            for id in discard {
                declarations.remove(&id);
            }
        }
        let text = self.doc.to_string();
        if parse::parse_named(&text, self.file)? != expected {
            return Err(literal());
        }
        Ok(Some(text))
    }
}

pub(crate) fn remove_person(
    ws: &Workspace,
    stage: &Workspace,
    request: &Request<'_>,
    progress: &dyn Progress,
) -> Result<bool> {
    let Some(files) = super::target::declarations(ws)? else {
        return Ok(false);
    };
    for file in files {
        let path = file.file.clone();
        let text = ws.read_relative(&path)?.ok_or_else(literal)?;
        let editor = Editor {
            ws,
            request,
            progress,
            file: &path,
            doc: super::document(&text)?,
        };
        if let Some(edited) = editor.edit(file)?
            && edited != text
        {
            crate::removeuser::write(&stage.absolute(&path)?, edited.as_bytes())?;
        }
    }
    Ok(true)
}
