use std::collections::BTreeMap;
use url::Url;

pub const DEFAULT_PASSWORD_LENGTH: usize = 24;
pub const DEFAULT_PIN_LENGTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickCreateType {
    Website,
    Pin,
    Generic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedWebsite {
    pub domain: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltQuickCreateSecret {
    pub path: String,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickAccessCommand {
    OpenQuickCreate {
        domain: String,
        username: String,
        label: String,
        description: String,
    },
    InstantCreate {
        domain: String,
        url: String,
        username: String,
        path: String,
        label: String,
        description: String,
    },
}

/// Strip leading/trailing slashes and collapse internal slashes for a single path segment.
pub fn sanitize_path_segment(segment: &str) -> String {
    let trimmed = segment.trim().trim_matches('/');
    let mut out = String::with_capacity(trimmed.len());
    let mut last_dash = false;
    for ch in trimmed.chars() {
        if ch == '/' {
            if !last_dash {
                out.push('-');
                last_dash = true;
            }
        } else {
            out.push(ch);
            last_dash = false;
        }
    }
    out
}

/// Normalize a website or URL input into a clean domain and URL matching Void Desktop.
pub fn normalize_website_input(input: &str) -> NormalizedWebsite {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return NormalizedWebsite {
            domain: String::new(),
            url: String::new(),
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    let has_scheme = lower.starts_with("http://") || lower.starts_with("https://");
    let candidate = if has_scheme {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };

    if let Ok(parsed) = Url::parse(&candidate) {
        if let Some(host_str) = parsed.host_str() {
            let mut hostname = host_str.to_ascii_lowercase();
            if hostname.starts_with("www.") && hostname[4..].contains('.') {
                hostname = hostname[4..].to_string();
            }
            let clean: String = hostname
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
                .collect();
            let clean = clean.trim_matches('.').to_string();
            if !clean.is_empty() {
                let url = if has_scheme {
                    trimmed.to_string()
                } else {
                    format!("https://{clean}")
                };
                return NormalizedWebsite { domain: clean, url };
            }
        }
    }

    let without_scheme = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else {
        trimmed
    };
    let head = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let mut fallback = sanitize_path_segment(head).to_ascii_lowercase();
    if fallback.starts_with("www.") && fallback[4..].contains('.') {
        fallback = fallback[4..].to_string();
    }
    if fallback.is_empty() {
        NormalizedWebsite {
            domain: String::new(),
            url: String::new(),
        }
    } else {
        let url = if has_scheme {
            trimmed.to_string()
        } else {
            format!("https://{fallback}")
        };
        NormalizedWebsite {
            domain: fallback,
            url,
        }
    }
}

/// Build the logical vault path and metadata matching `gopass new` and Void Desktop conventions.
pub fn build_quick_create_secret(
    kind: QuickCreateType,
    store: Option<&str>,
    domain: &str,
    username: &str,
    generic_path: Option<&str>,
) -> BuiltQuickCreateSecret {
    let store_prefix = match store {
        Some(s) if !s.is_empty() && s != "root" && s != "all" => format!("{}/", s.trim_matches('/')),
        _ => String::new(),
    };

    match kind {
        QuickCreateType::Website => {
            let norm = normalize_website_input(domain);
            let clean_user = sanitize_path_segment(username);
            let path = if norm.domain.is_empty() {
                String::new()
            } else if clean_user.is_empty() {
                format!("{store_prefix}websites/{}", norm.domain)
            } else {
                format!("{store_prefix}websites/{}/{}", norm.domain, clean_user)
            };
            let mut metadata = BTreeMap::new();
            if !clean_user.is_empty() {
                metadata.insert("username".into(), clean_user);
            }
            if !norm.url.is_empty() {
                metadata.insert("url".into(), norm.url);
            }
            BuiltQuickCreateSecret { path, metadata }
        }
        QuickCreateType::Pin => {
            let authority = sanitize_path_segment(domain);
            let name = sanitize_path_segment(username);
            let path = if authority.is_empty() {
                String::new()
            } else if name.is_empty() {
                format!("{store_prefix}pins/{authority}")
            } else {
                format!("{store_prefix}pins/{authority}/{name}")
            };
            let mut metadata = BTreeMap::new();
            if !authority.is_empty() {
                metadata.insert("authority".into(), authority);
            }
            if !name.is_empty() {
                metadata.insert("application".into(), name);
            }
            BuiltQuickCreateSecret { path, metadata }
        }
        QuickCreateType::Generic => {
            let clean_path = generic_path.unwrap_or(domain).trim().trim_matches('/');
            let clean_user = username.trim();
            let path = if clean_path.is_empty() {
                String::new()
            } else {
                format!("{store_prefix}{clean_path}")
            };
            let mut metadata = BTreeMap::new();
            if !clean_user.is_empty() {
                metadata.insert("username".into(), clean_user.to_string());
            }
            BuiltQuickCreateSecret { path, metadata }
        }
    }
}

/// Parse slash commands typed into Quick Access (`/`, `/new`, `/new domain`, `/new domain user`).
pub fn parse_quick_access_command(query: &str) -> Option<QuickAccessCommand> {
    let trimmed = query.trim();
    if !trimmed.starts_with('/') {
        return None;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let cmd = tokens.first()?.to_ascii_lowercase();

    if tokens.len() == 1 && matches!(cmd.as_str(), "/" | "/n" | "/ne" | "/new") {
        return Some(QuickAccessCommand::OpenQuickCreate {
            domain: String::new(),
            username: String::new(),
            label: "Quick Create Secret".into(),
            description: "Open Quick Create sheet — or type /new domain user for instant create"
                .into(),
        });
    }

    if cmd != "/new" {
        return None;
    }

    let arg1 = tokens.get(1).copied().unwrap_or("");
    let arg2 = tokens.get(2).copied().unwrap_or("");
    let norm = normalize_website_input(arg1);

    if tokens.len() == 2 {
        let display = if norm.domain.is_empty() {
            arg1.to_string()
        } else {
            norm.domain
        };
        return Some(QuickAccessCommand::OpenQuickCreate {
            domain: display.clone(),
            username: String::new(),
            label: format!("Quick Create for {display}"),
            description: "Tap to open Quick Create, or add a username for instant create".into(),
        });
    }

    let clean_user = sanitize_path_segment(arg2);
    if norm.domain.is_empty() || clean_user.is_empty() {
        let display = if norm.domain.is_empty() {
            arg1.to_string()
        } else {
            norm.domain
        };
        return Some(QuickAccessCommand::OpenQuickCreate {
            domain: display.clone(),
            username: clean_user,
            label: format!("Quick Create for {display}"),
            description: "Tap to open Quick Create, or add a username for instant create".into(),
        });
    }

    let path = format!("websites/{}/{}", norm.domain, clean_user);
    Some(QuickAccessCommand::InstantCreate {
        domain: norm.domain.clone(),
        url: norm.url,
        username: clean_user.clone(),
        path: path.clone(),
        label: format!("Instant Create {} / {}", norm.domain, clean_user),
        description: format!("Creates {path} (24 chars, no symbols) • Copies & syncs"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_www_and_adds_https() {
        let n = normalize_website_input("www.github.com/login");
        assert_eq!(n.domain, "github.com");
        assert_eq!(n.url, "https://github.com");

        let w = normalize_website_input("https://www.example.org/auth?x=1");
        assert_eq!(w.domain, "example.org");
        assert_eq!(w.url, "https://www.example.org/auth?x=1");
    }

    #[test]
    fn build_quick_create_website_and_pin() {
        let web = build_quick_create_secret(
            QuickCreateType::Website,
            Some("work"),
            "www.stripe.com",
            "david@example.com",
            None,
        );
        assert_eq!(web.path, "work/websites/stripe.com/david@example.com");
        assert_eq!(web.metadata.get("username").map(String::as_str), Some("david@example.com"));
        assert_eq!(web.metadata.get("url").map(String::as_str), Some("https://stripe.com"));

        let pin = build_quick_create_secret(QuickCreateType::Pin, None, "Chase", "ATM", None);
        assert_eq!(pin.path, "pins/Chase/ATM");
        assert_eq!(pin.metadata.get("authority").map(String::as_str), Some("Chase"));
        assert_eq!(pin.metadata.get("application").map(String::as_str), Some("ATM"));
    }

    #[test]
    fn parse_instant_create_command() {
        assert_eq!(
            parse_quick_access_command("/new github.com david"),
            Some(QuickAccessCommand::InstantCreate {
                domain: "github.com".into(),
                url: "https://github.com".into(),
                username: "david".into(),
                path: "websites/github.com/david".into(),
                label: "Instant Create github.com / david".into(),
                description: "Creates websites/github.com/david (24 chars, no symbols) • Copies & syncs".into(),
            })
        );
        assert!(matches!(
            parse_quick_access_command("/n"),
            Some(QuickAccessCommand::OpenQuickCreate { .. })
        ));
        assert_eq!(parse_quick_access_command("github"), None);
    }
}
