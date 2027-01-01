// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{Answer, ObjectType, OptionLimit, Snapshot};
use crate::log_runtime::push_json_str;

impl Answer {
    const fn text(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Yes => "yes",
            Self::No => "no",
            Self::NotApplicable => "notApplicable",
        }
    }
}

fn separate(out: &mut String, index: usize) {
    if index != 0 {
        out.push(',');
    }
}

fn strings(out: &mut String, values: &[&str]) {
    out.push('[');
    for (index, value) in values.iter().enumerate() {
        separate(out, index);
        push_json_str(out, value);
    }
    out.push(']');
}

fn conditions(out: &mut String, choices: &[OptionLimit]) {
    out.push_str(",\"conditions\":[");
    for (index, choice) in choices.iter().enumerate() {
        separate(out, index);
        let spec = &choice.spec;
        out.push_str("{\"field\":");
        push_json_str(out, spec.field);
        out.push_str(",\"rule\":");
        push_json_str(out, spec.constraint.name());
        out.push_str(",\"values\":");
        strings(out, spec.constraint.values());
        out.push_str(",\"whenField\":");
        push_json_str(out, spec.when_field);
        out.push_str(",\"whenValue\":");
        push_json_str(out, spec.when_value);
        out.push_str(",\"supported\":");
        push_json_str(out, choice.supported.text());
        out.push('}');
    }
    out.push(']');
}

fn types(out: &mut String, entries: &[ObjectType]) {
    out.push('[');
    for (index, entry) in entries.iter().enumerate() {
        separate(out, index);
        out.push_str("{\"type\":");
        push_json_str(out, entry.name);
        out.push_str(",\"supported\":");
        push_json_str(out, entry.supported.text());
        out.push_str(",\"builtIn\":");
        out.push_str(if entry.built_in { "true" } else { "false" });
        out.push_str(",\"transports\":[");
        for (index, carrier) in entry.transports.iter().enumerate() {
            separate(out, index);
            out.push_str("{\"type\":");
            push_json_str(out, carrier.name);
            out.push_str(",\"supported\":");
            push_json_str(out, carrier.supported.text());
            out.push_str(",\"security\":");
            strings(out, carrier.security);
            conditions(out, &carrier.conditions);
            out.push('}');
        }
        out.push(']');
        conditions(out, &entry.conditions);
        out.push_str(",\"platforms\":");
        strings(out, &entry.platforms);
        out.push('}');
    }
    out.push(']');
}

impl Snapshot<'_> {
    pub(in crate::api_runtime) fn json(&self) -> String {
        // Cache only the immutable build description. Access and host
        // decisions are always projected from this request's snapshot.
        let description = self.types.json_types.get_or_init(|| {
            let mut out = String::new();
            out.push_str(",\"inbounds\":");
            types(&mut out, &self.types.inbounds);
            out.push_str(",\"outbounds\":");
            types(&mut out, &self.types.outbounds);
            out.push_str(",\"groups\":");
            types(&mut out, &self.types.groups);
            out.push_str(",\"endpoints\":");
            types(&mut out, &self.types.endpoints);
            out
        });
        let mut out = String::with_capacity(description.len() + 12 * 1024);
        out.push_str("{\"operations\":[");
        for (index, entry) in self.operations().enumerate() {
            separate(&mut out, index);
            out.push_str("{\"name\":");
            push_json_str(&mut out, entry.name);
            out.push_str(",\"supported\":");
            push_json_str(&mut out, entry.supported.text());
            out.push_str(",\"available\":");
            push_json_str(&mut out, entry.available.text());
            out.push_str(",\"permitted\":");
            push_json_str(&mut out, entry.permitted.text());
            out.push('}');
        }
        out.push(']');
        out.push_str(description);
        out.push('}');
        out
    }
}
