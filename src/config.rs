use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    pub listen: SocketAddr,
    pub(crate) tls: Option<crate::tls::Files>,
    pub(crate) auth: Auth,
    pub(crate) shapes: Names<Shape>,
    pub(crate) profiles: Names<Profile>,
    pub(crate) budget: Budget,
    #[serde(default, rename = "quotas", deserialize_with = "replaced_by_budget")]
    _quotas: (),
    pub telemetry: Option<Telemetry>,
    pub(crate) jails: Option<Jails>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Auth {
    #[serde(default = "audience")]
    pub audience: String,
    pub issuers: Vec<Issuer>,
    pub subjects: Vec<String>,
}
fn audience() -> String {
    "vm-runner".into()
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Issuer {
    pub issuer: String,
    pub ca_file: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Shape {
    pub vcpus: NonZeroU32,
    #[serde(rename = "memoryMiB")]
    pub memory: NonZeroU32,
    #[serde(rename = "diskMiB")]
    pub disk: NonZeroU32,
    #[serde(default = "disk_rate", rename = "diskMBps")]
    pub disk_mbps: NonZeroU32,
    #[serde(default = "net_rate", rename = "netMbps")]
    pub net_mbps: NonZeroU32,
}
const POD_OVERHEAD_MIB: u64 = 128;
// Kubernetes refuses a pod whose activeDeadlineSeconds is larger.
const MAX_POD_DEADLINE_SECONDS: u64 = i32::MAX as u64;
impl Shape {
    pub fn pod_memory(&self) -> u64 {
        u64::from(self.memory.get()) + POD_OVERHEAD_MIB
    }
}
fn disk_rate() -> NonZeroU32 {
    const { NonZeroU32::new(100).expect("nonzero default") }
}
fn net_rate() -> NonZeroU32 {
    const { NonZeroU32::new(200).expect("nonzero default") }
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Profile {
    pub shape: String,
    pub image: String,
    #[serde(rename = "browser")]
    _browser: Browser,
    pub idle_seconds: u64,
    pub max_seconds: u64,
    pub egress: Egress,
    #[serde(default, skip_serializing_if = "Requirements::is_empty")]
    pub preconditions: Requirements,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<bool>,
}
impl Profile {
    pub fn omit(&self, telemetry: Option<&Telemetry>) -> Omit {
        let mut omit = telemetry.map_or_else(Omit::default, |t| t.omit.clone());
        omit.sensitive = !self.preconditions.is_empty();
        omit
    }
    pub fn models_enabled(&self) -> bool {
        self.models.unwrap_or(self.preconditions.is_empty())
    }
}
impl Config {
    pub(crate) fn vm_profiles(&self) -> impl Iterator<Item = (&str, &Profile, &Shape)> {
        self.profiles.0.iter().filter_map(|(name, profile)| {
            Some((name.as_str(), profile, self.shapes.get(&profile.shape)?))
        })
    }
}
pub(crate) type Requirements = Names<Requirement>;

impl Default for Requirements {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl serde::Serialize for Requirements {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter().map(|(name, requirement)| (name, requirement)))
    }
}

impl Requirements {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.iter().map(|(key, _)| key)
    }

    pub fn sorted_names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.keys().cloned().collect();
        names.sort();
        names
    }
}

#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Requirement {
    pub kind: String,
    #[serde(default = "thirty_seconds")]
    pub min_remaining_seconds: u64,
    #[serde(default)]
    pub sign_in: String,
    #[serde(default)]
    pub cookie: String,
}
fn thirty_seconds() -> u64 {
    30
}
#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Browser {
    Headless,
    Headful,
}
#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Egress {
    #[cfg(test)]
    #[serde(skip)]
    pub resolve_as: Option<String>,
    pub allow: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "one_site_of"
    )]
    pub one_site_of: Option<String>,
    #[serde(default)]
    pub allow_private: Vec<ipnet::IpNet>,
    #[serde(default = "egress_idle")]
    pub idle_seconds: NonZeroU32,
    #[serde(default = "egress_lifetime")]
    pub max_connection_seconds: NonZeroU32,
    #[serde(default = "egress_connections")]
    pub max_connections: NonZeroU32,
    #[serde(rename = "dns")]
    _dns: Dns,
}
fn one_site_of<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(|name| Some(name.to_ascii_lowercase()))
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AllowScheme {
    Http,
    Https,
}
pub(crate) struct AllowEntry<'a> {
    pub host: &'a str,
    pub scheme: AllowScheme,
    pub port: u16,
}
pub(crate) fn allow_entry(value: &str) -> Option<AllowEntry<'_>> {
    let (scheme, authority) = if let Some(authority) = value.strip_prefix("http://") {
        (AllowScheme::Http, authority)
    } else {
        (AllowScheme::Https, value.strip_prefix("https://")?)
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok().filter(|p| *p != 0)?),
        None => (
            authority,
            match scheme {
                AllowScheme::Http => 80,
                AllowScheme::Https => 443,
            },
        ),
    };
    let suffix = host.strip_prefix("*.").unwrap_or(host);
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return None;
    }
    Some(AllowEntry { host, scheme, port })
}
fn egress_idle() -> NonZeroU32 {
    const { NonZeroU32::new(90).expect("nonzero default") }
}
fn egress_lifetime() -> NonZeroU32 {
    const { NonZeroU32::new(1800).expect("nonzero default") }
}
// One worker and one DNS lookup per connection, plus refusal export and spare work,
// must fit Tokio's default 512 blocking threads: 2 * 255 + 2 = 512.
const MAX_EGRESS_CONNECTIONS: u32 = 255;
fn egress_connections() -> NonZeroU32 {
    const { NonZeroU32::new(128).expect("nonzero default") }
}
#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Dns {
    Runner,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Budget {
    #[serde(rename = "memoryMiB")]
    pub memory: NonZeroU64,
    #[serde(default, rename = "disksGiB")]
    pub disks: Option<NonZeroU64>,
    pub per_caller: PerCaller,
}
impl Budget {
    pub fn disks_mib(&self) -> u64 {
        self.disks
            .map_or(u64::MAX, |disks| disks.get().saturating_mul(1024))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PerCaller {
    pub running: NonZeroU32,
}
fn replaced_by_budget<'de, D: Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom(
        "`quotas` is replaced by `budget: {memoryMiB: N, perCaller: {running: N}}`: memoryMiB is \
         what every VM on this machine may use together, each counted as its shape's memoryMiB \
         plus 128, and running is how many VMs one caller may have",
    ))
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Telemetry {
    #[serde(default)]
    pub(crate) otlp: Option<Otlp>,
    #[serde(default)]
    pub(crate) detail: DetailConfig,
    #[serde(default)]
    pub(crate) omit: Omit,
}
#[derive(Clone, Copy, Debug, Default, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Detail {
    Drip,
    #[default]
    Standard,
    Full,
}
impl Detail {
    pub(crate) const fn filter(self) -> &'static str {
        match self {
            Self::Drip => "info",
            Self::Standard => "debug",
            Self::Full => "trace",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Category {
    VmLifecycle,
    VmExec,
    EgressExchange,
    EgressDns,
    EgressConnect,
    EgressDrop,
    Telemetry,
}
impl Category {
    pub(crate) const ALL: [Self; 7] = [
        Self::VmLifecycle,
        Self::VmExec,
        Self::EgressExchange,
        Self::EgressDns,
        Self::EgressConnect,
        Self::EgressDrop,
        Self::Telemetry,
    ];
    pub(crate) fn from_target(target: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|category| category.target() == target)
    }
    pub(crate) const fn target(self) -> &'static str {
        match self {
            Self::VmLifecycle => "vm.lifecycle",
            Self::VmExec => "vm.exec",
            Self::EgressExchange => "egress.exchange",
            Self::EgressDns => "egress.dns",
            Self::EgressConnect => "egress.connect",
            Self::EgressDrop => "egress.drop",
            Self::Telemetry => "telemetry",
        }
    }
}
impl serde::Serialize for Category {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.target())
    }
}
#[derive(Clone, Debug, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DetailConfig {
    #[serde(default)]
    pub default: Detail,
    #[serde(default, deserialize_with = "categories")]
    pub categories: BTreeMap<Category, Detail>,
}
fn categories<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<Category, Detail>, D::Error> {
    let entries = BTreeMap::<String, Detail>::deserialize(deserializer)?;
    let mut categories = BTreeMap::new();
    let mut unknown = Vec::new();
    for (key, detail) in entries {
        if let Some(category) = Category::from_target(&key) {
            categories.insert(category, detail);
        } else {
            unknown.push(key);
        }
    }
    if !unknown.is_empty() {
        return Err(serde::de::Error::custom(format!(
            "unknown telemetry categories: {}",
            unknown.join(", ")
        )));
    }
    Ok(categories)
}
impl DetailConfig {
    pub(crate) fn level(&self, category: Category) -> Detail {
        self.categories
            .get(&category)
            .copied()
            .unwrap_or(self.default)
    }
    pub(crate) fn filter(&self) -> String {
        let mut filter = String::from("info");
        for category in Category::ALL {
            filter.push_str(&format!(
                ",{}={}",
                category.target(),
                self.level(category).filter()
            ));
        }
        filter.push_str(",hyper=off,tonic=off,h2=off,reqwest=off,opentelemetry=off");
        filter
    }
}
#[derive(Clone, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Omit {
    #[serde(skip)]
    pub sensitive: bool,
    #[serde(default)]
    pub headers: Vec<OmitName>,
    #[serde(default)]
    pub query_keys: Vec<OmitName>,
}
#[derive(Clone)]
pub(crate) enum OmitName {
    Exact(String),
    Prefix(String),
}
impl serde::Serialize for OmitName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Exact(name) => serializer.serialize_str(name),
            Self::Prefix(stem) => serializer.serialize_str(&format!("{stem}*")),
        }
    }
}
impl<'de> Deserialize<'de> for OmitName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?.to_lowercase();
        let (stem, prefix) = match name.strip_suffix('*') {
            Some(stem) => (stem, true),
            None => (name.as_str(), false),
        };
        if stem.is_empty() || stem.contains('*') || stem.chars().any(char::is_control) {
            return Err(serde::de::Error::custom(
                "omit name must be nonempty and may have only a trailing *",
            ));
        }
        Ok(if prefix {
            Self::Prefix(stem.into())
        } else {
            Self::Exact(stem.into())
        })
    }
}
#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Otlp {
    pub protocol: Protocol,
    pub endpoint: String,
    pub ca_bundle_file: Option<PathBuf>,
    pub headers_file: Option<PathBuf>,
}
#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Protocol {
    Grpc,
    Http,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Jails {
    pub namespace: String,
    pub image: String,
    pub image_cache_host_path: PathBuf,
    // Controller-only: a jail pod is given its own drive's directory and never this parent.
    #[serde(default, skip_serializing)]
    pub drives_host_path: Option<PathBuf>,
    pub controller_audience: String,
    pub controller_subject: String,
    pub token_file: PathBuf,
    // The jail refuses a config key it doesn't know, so this stays with the controller.
    #[serde(default, skip_serializing)]
    pub cpu_request_milli: Option<NonZeroU32>,
    #[serde(default = "max_file", rename = "maxFileMiB", skip_serializing)]
    pub max_file_mib: NonZeroU32,
    #[serde(default = "fetch_timeout")]
    pub fetch_timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<Models>,
}
#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Models {
    pub upstream: String,
    pub client_cert_secret: String,
    // Written by the controller into each jail's config; ignored in the controller's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}
fn max_file() -> NonZeroU32 {
    const { NonZeroU32::new(64).expect("nonzero default") }
}
fn fetch_timeout() -> u64 {
    15 * 60
}
pub(crate) fn digest_pinned(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(name, hash)| {
        !name.is_empty() && hash.len() == 64 && hash.bytes().all(|c| c.is_ascii_hexdigit())
    })
}
pub(crate) fn digest(image: &str) -> &str {
    image
        .rsplit_once("@sha256:")
        .map_or(image, |(_, hash)| hash)
}
pub(crate) struct Names<T>(pub Vec<(String, T)>);
impl<T> Names<T> {
    pub fn get(&self, key: &str) -> Option<&T> {
        self.0
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }
}
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Names<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Entries<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Entries<T> {
            type Value = Names<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("named entries")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(Names(entries))
            }
        }
        d.deserialize_map(Entries(std::marker::PhantomData))
    }
}
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Conflict {
    #[error("duplicate name: {0}")]
    Duplicate(String),
    #[error("unknown shape in profile: {0}")]
    Shape(String),
    #[error("a profile's name must not be empty or hold a dot or a slash: {0:?}")]
    ProfileName(String),
    #[error("empty allow list: {0}")]
    EmptyAllow(String),
    #[error(
        "egress allow entry in profile {0} must be http://host[:port] or https://host[:port]: {1}"
    )]
    EgressAllow(String, String),
    #[error("profiles.{0}.egress.oneSiteOf must be a plain domain such as previews.example.com")]
    SiteDomain(String),
    #[error("profiles.{0}.egress.oneSiteOf requires a precondition with signIn")]
    SiteLogin(String),
    #[error(
        "idleSeconds and maxSeconds must be from 60 to 2147483647, with idleSeconds <= maxSeconds: {0}"
    )]
    Lifetime(String),
    #[error("a VM of profile {0} takes {1} MiB, overhead included, more than budget.memoryMiB")]
    Budget(String, u64),
    #[error("a VM of profile {0} has a disk of {1} MiB, more than budget.disksGiB")]
    Disk(String, u64),
    #[error("egress.maxConnections exceeds 255 (Tokio blocking-pool budget): {0}")]
    EgressConnections(String),
    #[error("invalid service account subject: {0}")]
    Subject(String),
    #[error("profile image must be pinned to a sha256 digest: {0}")]
    Image(String),
    #[error("invalid precondition: profiles.{0}.preconditions.{1}{2}")]
    Precondition(String, String, &'static str),
    #[error("invalid jails configuration: {0}")]
    Jails(&'static str),
    #[error("invalid tls configuration: {0}")]
    Tls(crate::tls::Error),
}
pub(crate) fn service_account(s: &str) -> bool {
    matches!(s.split(':').collect::<Vec<_>>().as_slice(), ["system", "serviceaccount", ns, name] if !ns.is_empty() && !name.is_empty() && !s.contains('*'))
}
fn duplicates<'a>(names: impl Iterator<Item = &'a str>, errors: &mut Vec<Conflict>) {
    let mut seen = HashSet::new();
    for name in names {
        if !seen.insert(name) {
            errors.push(Conflict::Duplicate(name.into()));
        }
    }
}
impl Config {
    pub async fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(serde_yaml_ng::from_slice(&tokio::fs::read(path).await?)?)
    }
    pub fn conflicts(&self) -> Vec<Conflict> {
        let mut errors = Vec::new();
        if let Some(jails) = &self.jails {
            if let Some(request) = jails.cpu_request_milli
                && self.profiles.0.iter().any(|(_, profile)| {
                    self.shapes.0.iter().any(|(name, shape)| {
                        name == &profile.shape
                            && u64::from(request.get()) > u64::from(shape.vcpus.get()) * 1000
                    })
                })
            {
                errors.push(Conflict::Jails("cpuRequestMilli"));
            }
            if let Some(models) = &jails.models {
                for (valid, field) in [
                    (
                        crate::egress::models::upstream(&models.upstream).is_ok(),
                        "models.upstream",
                    ),
                    (
                        !models.client_cert_secret.is_empty(),
                        "models.clientCertSecret",
                    ),
                    (
                        models
                            .subject
                            .as_deref()
                            .is_none_or(|s| crate::egress::models::subject(s).is_ok()),
                        "models.subject",
                    ),
                ] {
                    if !valid {
                        errors.push(Conflict::Jails(field));
                    }
                }
            }
            if jails.drives_host_path.is_some() && self.budget.disks.is_none() {
                errors.push(Conflict::Jails("drivesHostPath needs budget.disksGiB"));
            }
            for (valid, field) in [
                (
                    jails
                        .drives_host_path
                        .as_ref()
                        .is_none_or(|path| path.is_absolute()),
                    "drivesHostPath",
                ),
                (!jails.namespace.is_empty(), "namespace"),
                (digest_pinned(&jails.image), "image"),
                (jails.fetch_timeout_seconds > 0, "fetchTimeoutSeconds"),
                (
                    jails.image_cache_host_path.is_absolute(),
                    "imageCacheHostPath",
                ),
                (jails.token_file.is_absolute(), "tokenFile"),
                (
                    jails.controller_audience == "vm-runner-jail",
                    "controllerAudience",
                ),
                (
                    service_account(&jails.controller_subject),
                    "controllerSubject",
                ),
            ] {
                if !valid {
                    errors.push(Conflict::Jails(field));
                }
            }
        }
        duplicates(self.shapes.0.iter().map(|(n, _)| n.as_str()), &mut errors);
        duplicates(self.profiles.0.iter().map(|(n, _)| n.as_str()), &mut errors);
        duplicates(
            self.auth.issuers.iter().map(|i| i.issuer.as_str()),
            &mut errors,
        );
        duplicates(self.auth.subjects.iter().map(String::as_str), &mut errors);
        for subject in &self.auth.subjects {
            if !service_account(subject) {
                errors.push(Conflict::Subject(subject.clone()));
            }
        }
        for (name, profile) in &self.profiles.0 {
            if name.is_empty() || name.contains(['.', '/']) {
                errors.push(Conflict::ProfileName(name.clone()));
            }
            let mut seen = HashSet::new();
            for (key, requirement) in &profile.preconditions.0 {
                if !seen.insert(key) {
                    errors.push(Conflict::Duplicate(format!(
                        "profiles.{name}.preconditions.{key}"
                    )));
                }
                for (valid, suffix) in [
                    (crate::preconditions::valid_name(key), ""),
                    (requirement.kind == crate::preconditions::JWT, ".kind"),
                    (
                        requirement.min_remaining_seconds < 300,
                        ".minRemainingSeconds",
                    ),
                    (
                        crate::egress::session::valid_path(&requirement.sign_in),
                        ".signIn: required, the path that takes the login, such as /sessions/pass",
                    ),
                    (
                        crate::egress::session::valid_cookie(&requirement.cookie),
                        ".cookie: required, the name of the site's session cookie",
                    ),
                ] {
                    if !valid {
                        errors.push(Conflict::Precondition(name.clone(), key.clone(), suffix));
                    }
                }
            }
            if !digest_pinned(&profile.image) {
                errors.push(Conflict::Image(name.clone()));
            }
            match self.shapes.get(&profile.shape) {
                None => errors.push(Conflict::Shape(name.clone())),
                Some(shape) => {
                    if shape.pod_memory() > self.budget.memory.get() {
                        errors.push(Conflict::Budget(name.clone(), shape.pod_memory()));
                    }
                    let disk = u64::from(shape.disk.get());
                    if disk > self.budget.disks_mib() {
                        errors.push(Conflict::Disk(name.clone(), disk));
                    }
                }
            }
            if profile.idle_seconds < 60
                || profile.max_seconds < 60
                || profile.idle_seconds > profile.max_seconds
                || profile.max_seconds > MAX_POD_DEADLINE_SECONDS
            {
                errors.push(Conflict::Lifetime(name.clone()));
            }
            if profile.egress.max_connections.get() > MAX_EGRESS_CONNECTIONS {
                errors.push(Conflict::EgressConnections(name.clone()));
            }
            if profile.egress.allow.is_empty() {
                errors.push(Conflict::EmptyAllow(name.clone()));
            }
            if let Some(domain) = &profile.egress.one_site_of {
                if !domain.contains('.')
                    || domain.ends_with('.')
                    || domain.contains('_')
                    || tokio_rustls::rustls::pki_types::DnsName::try_from(domain.as_str()).is_err()
                {
                    errors.push(Conflict::SiteDomain(name.clone()));
                }
                if profile.preconditions.is_empty() {
                    errors.push(Conflict::SiteLogin(name.clone()));
                }
            }
            for entry in &profile.egress.allow {
                if allow_entry(entry).is_none() {
                    errors.push(Conflict::EgressAllow(name.clone(), entry.clone()));
                }
            }
        }
        errors
    }
}

#[test]
fn the_kubernetes_example_has_no_conflicts_with_its_options_off_or_on() {
    let off = include_str!("../examples/kubernetes.yaml");
    let on = ["#tls ", "#keep ", "#signin ", "#models ", "#otlp "]
        .iter()
        .fold(off.to_owned(), |text, option| text.replace(option, ""));
    for manifest in [off, on.as_str()] {
        let objects: Vec<_> = serde_yaml_ng::Deserializer::from_str(manifest)
            .map(|object| serde_json::Value::deserialize(object).unwrap())
            .collect();
        let config = objects
            .iter()
            .find_map(|object| object["data"]["vm-runner.yaml"].as_str())
            .unwrap();
        let config: Config = serde_yaml_ng::from_str(config).unwrap();
        assert!(config.jails.is_some());
        assert!(config.conflicts().is_empty(), "{:?}", config.conflicts());
    }
}

#[test]
fn duplicate_preconditions_cannot_erase_conflicts_or_lower_the_minimum() {
    for (kind, minimum, expected) in [("bad", 300, 3), ("jwt", 299, 1)] {
        let yaml = include_str!("../examples/vm-runner.yaml").replace("    shape: pw-1c1g", &format!(
            "    shape: pw-1c1g\n    preconditions:\n      one: {{kind: {kind}, minRemainingSeconds: {minimum}, signIn: /in, cookie: c}}\n      one: {{kind: jwt, minRemainingSeconds: 0, signIn: /in, cookie: c}}"
        ));
        let config: Config = serde_yaml_ng::from_str(&yaml).unwrap();
        let errors = config.conflicts();
        assert_eq!(errors.len(), expected);
        assert!(errors.contains(&Conflict::Duplicate(
            "profiles.travel.preconditions.one".into()
        )));
        if minimum == 300 {
            for suffix in [".kind", ".minRemainingSeconds"] {
                assert!(errors.contains(&Conflict::Precondition(
                    "travel".into(),
                    "one".into(),
                    suffix
                )));
            }
        }
    }
}

#[test]
fn a_login_without_a_usable_sign_in_path_and_cookie_is_refused_at_load_and_both_are_named() {
    let messages = |given: &str| {
        let yaml = include_str!("../examples/vm-runner.yaml").replace(
            "    shape: pw-1c1g",
            &format!("    shape: pw-1c1g\n    preconditions:\n      site: {{kind: jwt{given}}}"),
        );
        let config: Config = serde_yaml_ng::from_str(&yaml).unwrap();
        let conflicts = config.conflicts();
        conflicts
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    let site = "invalid precondition: profiles.travel.preconditions.site";
    let sign_in =
        format!("{site}.signIn: required, the path that takes the login, such as /sessions/pass");
    let cookie = format!("{site}.cookie: required, the name of the site's session cookie");
    assert_eq!(messages(""), [sign_in.clone(), cookie.clone()]);
    let good = ", signIn: /sessions/pass, cookie: _site_session";
    assert!(messages(good).is_empty());
    for bad in [
        "sessions/pass",
        "https://site.example/in",
        "'/in#top'",
        "'/a b'",
    ] {
        let given = format!(", signIn: {bad}, cookie: _site_session");
        assert_eq!(messages(&given), std::slice::from_ref(&sign_in), "{bad}");
    }
    for bad in ["''", "_site_session=", "'a;b'", "'a b'"] {
        let given = format!(", signIn: /in, cookie: {bad}");
        assert_eq!(messages(&given), std::slice::from_ref(&cookie), "{bad}");
    }
}

#[test]
fn one_site_of_requires_a_plain_domain_and_a_declared_sign_in_together() {
    let profile = |domain: &str, preconditions: &str| {
        let yaml = include_str!("../examples/vm-runner.yaml").replace(
            "    egress:",
            &format!(
                "    preconditions: {{{preconditions}}}\n    egress:\n      oneSiteOf: {domain}"
            ),
        );
        serde_yaml_ng::from_str::<Config>(&yaml).unwrap()
    };
    let login = "site: {kind: jwt, signIn: /in, cookie: session}";
    let valid = profile("Previews.Example.com", login);
    assert!(valid.conflicts().is_empty());
    let serialized = serde_json::to_value(&valid.profiles.0[0].1).unwrap();
    assert_eq!(serialized["egress"]["oneSiteOf"], "previews.example.com");
    let missing = Conflict::SiteLogin("travel".into());
    assert_eq!(profile("previews.example.com", "").conflicts(), [missing]);
    assert!(matches!(
        profile("previews.example.com", "site: {kind: jwt, cookie: session}")
            .conflicts()
            .as_slice(),
        [Conflict::Precondition(_, _, suffix)] if suffix.starts_with(".signIn:")
    ));
    for invalid in [
        "''",
        "null",
        "https://example.com",
        "'*.example.com'",
        "example.com:443",
        "example.com/path",
        "example",
        "example..com",
        "example.com.",
        "-bad.example.com",
        "bad-.example.com",
        "a_b.example.com",
        "127.0.0.1",
        "'[::1]'",
        &format!("{}.example.com", "a".repeat(64)),
    ] {
        assert_eq!(
            profile(invalid, "").conflicts(),
            [
                Conflict::SiteDomain("travel".into()),
                Conflict::SiteLogin("travel".into())
            ],
            "{invalid}"
        );
    }
}
