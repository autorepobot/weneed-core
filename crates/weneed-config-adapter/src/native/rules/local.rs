// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Parse one immutable image per canonical source while preserving its configured watch path.

use std::cell::OnceCell;
use std::collections::{HashMap, hash_map::Entry};
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use weneed_routing_core::MmdbDatabase;

use super::source_path::configured_name;
use super::{
    ConfigError, ConfigErrorKind, ConfigWarning, JsonObject, NativeRuleSetFormatPlan,
    ParsedRuleSetPayload, RulePayloadFormat, invalid, optional_bool, parse_max_size,
    parse_payload_inner, required_string,
};
use crate::native::connection_policy::sha256_bytes;

#[derive(Default)]
pub(super) struct LocalRuleFiles {
    snapshots: HashMap<(PathBuf, bool), Snapshot>,
}

struct Snapshot {
    source: Source,
    digest: OnceCell<[u8; 32]>,
}

enum Source {
    Bytes(Vec<u8>),
    Database(Arc<MmdbDatabase>),
}

impl Source {
    fn view(&self) -> (&[u8], Option<&Arc<MmdbDatabase>>) {
        match self {
            Self::Bytes(bytes) => (bytes, None),
            Self::Database(db) => (db.as_bytes(), Some(db)),
        }
    }
}

pub(super) struct LoadedLocalRules {
    pub(super) path: PathBuf,
    pub(super) format: NativeRuleSetFormatPlan,
    pub(super) payload: ParsedRuleSetPayload,
    pub(super) initial_sha256: Option<[u8; 32]>,
    pub(super) auto_reload: bool,
}

pub(super) struct LocalRuleSet {
    source: String,
    path: String,
    max_size: u64,
    format: RulePayloadFormat,
    template: bool,
    auto_reload: bool,
}

impl LocalRuleSet {
    pub(super) fn parse(mut object: JsonObject, template: bool) -> Result<Self, ConfigError> {
        let path = object.field_path("path");
        let source = required_string(&mut object, "path")?;
        let format = RulePayloadFormat::parse(&mut object)?;
        let select_template = matches!(
            &format,
            RulePayloadFormat::Geodata { select, .. } | RulePayloadFormat::Mmdb { select, .. }
                if select.contains("{tag}")
        );
        if template && !source.contains("{tag}") && !select_template {
            return Err(invalid(
                &path,
                "the local file path or geodata selector must include {tag}",
            ));
        }
        let size_path = object.field_path("maxSizeBytes");
        let max_size = parse_max_size(&mut object, &size_path)?;
        let auto_reload = optional_bool(&mut object, "autoReload")?.unwrap_or(false);
        object.finish()?;
        Ok(Self {
            source,
            path,
            max_size,
            format,
            template,
            auto_reload,
        })
    }

    pub(super) fn read(
        &self,
        directory: Option<&Path>,
        tag: &str,
        allow_manual: bool,
        warnings: &mut Vec<ConfigWarning>,
        files: &mut LocalRuleFiles,
    ) -> Result<LoadedLocalRules, ConfigError> {
        let source = if self.template {
            self.source.replace("{tag}", tag)
        } else {
            self.source.clone()
        };
        let resolved = configured_name(&source, &self.path, directory)?;
        // Only the parse cache uses the real path. Reopening the configured name later
        // must also follow replacements of symlinked parent directories.
        let canonical = resolved
            .canonicalize()
            .map_err(|_| invalid(&self.path, "cannot inspect local rule set file"))?;
        let format = NativeRuleSetFormatPlan {
            tag: tag.into(),
            path_hint: self.path.clone().into(),
            max_size_bytes: self.max_size,
            format: self.format.expand(tag, self.template),
        };
        let snapshot = match files.snapshots.entry((canonical, format.is_mmdb())) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let (path, mmdb) = entry.key();
                let source = self.open(path, *mmdb)?;
                entry.insert(Snapshot {
                    source,
                    digest: OnceCell::new(),
                })
            }
        };
        let (bytes, database) = snapshot.source.view();
        if bytes.len() as u64 > self.max_size {
            return Err(invalid(
                &self.path,
                if database.is_some() {
                    "MMDB exceeds its byte limit"
                } else {
                    "local rule set exceeds its byte limit"
                },
            ));
        }
        let (parsed, cfg_err) = parse_payload_inner(
            tag,
            &self.path,
            &format.format,
            self.max_size,
            bytes,
            database,
        );
        if let Some(err) = cfg_err {
            return Err(err);
        }
        let payload = parsed.map_err(|msg| {
            // Unreachable when ConfigError branch ran; safeguard.
            ConfigError::new(&self.path, ConfigErrorKind::UnsupportedField { field: msg })
        })?;
        for w in &payload.warnings {
            warnings.push(ConfigWarning {
                path: self.path.clone(),
                message: w.clone().into(),
            });
        }
        Ok(LoadedLocalRules {
            path: resolved,
            format,
            payload,
            auto_reload: self.auto_reload,
            initial_sha256: (self.auto_reload || allow_manual)
                .then(|| *snapshot.digest.get_or_init(|| sha256_bytes(bytes))),
        })
    }

    fn open(&self, path: &Path, mmdb: bool) -> Result<Source, ConfigError> {
        let inspect = |_| invalid(&self.path, "cannot inspect local rule set file");
        let check = |meta: &std::fs::Metadata| {
            if !meta.is_file() || meta.len() > self.max_size {
                return Err(invalid(
                    &self.path,
                    "local rule set must be a regular file within its byte limit",
                ));
            }
            if meta.len() == 0 {
                return Err(invalid(&self.path, "rule set file is empty"));
            }
            Ok(())
        };
        check(&std::fs::metadata(path).map_err(inspect)?)?;
        let file =
            File::open(path).map_err(|_| invalid(&self.path, "cannot open local rule set file"))?;
        if mmdb {
            return MmdbDatabase::from_file(file, self.max_size)
                .map(|db| Source::Database(Arc::new(db)))
                .map_err(|error| invalid(&self.path, error));
        }
        let before = file.metadata().map_err(inspect)?;
        check(&before)?;
        let mut bytes = Vec::new();
        (&file)
            .take(self.max_size.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| invalid(&self.path, "cannot read local rule set file"))?;
        if bytes.len() as u64 > self.max_size {
            return Err(invalid(&self.path, "local rule set exceeds its byte limit"));
        }
        let after = file.metadata().map_err(inspect)?;
        if before.len() != bytes.len() as u64
            || before.len() != after.len()
            || before.modified().ok() != after.modified().ok()
        {
            return Err(invalid(
                &self.path,
                "local rule set file changed during load",
            ));
        }
        Ok(Source::Bytes(bytes))
    }
}
