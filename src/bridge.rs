//! Muse Bridge (prototype): CanCut membuka koneksi keluar ke relay mailbox,
//! Muse mengirim tool terstruktur lewat relay, dan CanCut mengeksekusinya
//! secara lokal lewat pintu yang sama dengan Agent AI (`parse_agent_command`
//! + `Editor::apply`). Tidak ada tap automation, tidak ada parsing output
//! chat, dan tidak ada akses file bebas: media/timeline dideskripsikan
//! tanpa path, izin bertingkat ditegakkan di perangkat ini (bukan hanya di
//! relay), dan sesi hanya hidup selama pengguna menyalakannya di foreground.
//!
//! Protokol mengikuti Gate 0 simulator (relay mailbox):
//!   POST /v1/pairings                 -> kode pairing + device token
//!   GET  /v1/device/session           -> sesi hasil pairing
//!   GET  /v1/sessions/{id}/next       -> long-poll command berikutnya
//!   POST /v1/sessions/{id}/results    -> hasil + revision_before/after
//!   POST /v1/sessions/{id}/stop       -> Hentikan: antrean dibatalkan
//!   POST /v1/sessions/{id}/revoke     -> cabut: semua gagal tertutup
//!
//! Token hanya hidup di memori selama sesi dan tidak pernah masuk log.
use crate::agent::{Consent, describe_media, describe_timeline};
use crate::commands::{AGENT_COMMANDS, Editor, agent_names, label, parse_agent_command};
use crate::media::{LibServices, Library};
use crate::model::{Project, TPS, secs};
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const PROTOCOL_VERSION: u64 = 1;
/// Batas batch apply_commands per request (MVP: 50).
const MAX_BATCH: usize = 50;
/// Berapa hasil request terakhir yang diingat untuk idempotency.
const SEEN_LIMIT: usize = 500;
const AUDIT_LIMIT: usize = 200;
/// Long-poll relay; Hentikan membangunkan poll lewat jawaban 410 relay.
const POLL_TIMEOUT_SECS: u64 = 25;
/// Kode pairing relay berumur pendek; berhenti menunggu sesudah ini.
const PAIRING_WAIT_SECS: u64 = 150;

/// Izin sesi Bridge. Semua mati kecuali baca; dipilih pengguna saat pairing
/// dan ditegakkan ulang di perangkat untuk setiap tool/command.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Permissions {
    pub read: bool,
    pub edit: bool,
    pub delete: bool,
    pub preview: bool,
    pub transcript: bool,
    pub export: bool,
}
impl Default for Permissions {
    fn default() -> Self {
        Permissions {
            read: true,
            edit: false,
            delete: false,
            preview: false,
            transcript: false,
            export: false,
        }
    }
}
impl Permissions {
    pub fn to_list(&self) -> Vec<&'static str> {
        let mut v = vec![];
        if self.read {
            v.push("read");
        }
        if self.edit {
            v.push("edit");
        }
        if self.delete {
            v.push("delete");
        }
        if self.preview {
            v.push("preview");
        }
        if self.transcript {
            v.push("transcript");
        }
        if self.export {
            v.push("export");
        }
        v
    }
    fn has(&self, name: &str) -> bool {
        match name {
            "read" => self.read,
            "edit" => self.edit,
            "delete" => self.delete,
            "preview" => self.preview,
            "transcript" => self.transcript,
            "export" => self.export,
            _ => false,
        }
    }
}

/// Izin yang dibutuhkan sebuah tool Bridge; None = tool tidak dikenal.
fn tool_permission(tool: &str) -> Option<&'static str> {
    Some(match tool {
        "get_session" | "get_media" | "get_timeline" | "list_catalog" => "read",
        "apply_commands" | "apply_edit" | "undo" | "redo" | "undo_session" => "edit",
        "delete_clips" => "delete",
        "preview_frame" | "contact_sheet" => "preview",
        "request_export" => "export",
        _ => return None,
    })
}

fn is_write_tool(tool: &str) -> bool {
    matches!(
        tool,
        "apply_commands" | "apply_edit" | "delete_clips" | "undo" | "redo" | "undo_session"
    )
}

#[derive(Clone, Debug, PartialEq)]
pub enum Phase {
    Off,
    Connecting,
    /// Menunggu Muse menukar kode pairing ini jadi sesi.
    Pairing(String),
    Active,
    Stopped,
    Revoked,
    Failed(String),
}
impl Phase {
    pub fn busy(&self) -> bool {
        matches!(self, Phase::Connecting | Phase::Pairing(_) | Phase::Active)
    }
    pub fn status_text(&self) -> String {
        match self {
            Phase::Off => "Mati. Muse tidak terhubung.".into(),
            Phase::Connecting => "Menghubungi relay…".into(),
            Phase::Pairing(_) => "Menunggu Muse memakai kode pairing…".into(),
            Phase::Active => "Terhubung. Muse bisa memakai tool sesuai izin sesi ini.".into(),
            Phase::Stopped => "Dihentikan. Antrean dibatalkan, command baru ditolak.".into(),
            Phase::Revoked => "Pairing dicabut. Semua command ditolak.".into(),
            Phase::Failed(e) => format!("Gagal: {e}"),
        }
    }
}

struct State {
    phase: Phase,
    relay_url: String,
    project_id: String,
    project_name: String,
    permissions: Permissions,
    device_token: Option<String>,
    session_id: Option<String>,
    /// request_id -> envelope hasil, untuk idempotency di sisi perangkat.
    seen: HashMap<String, Value>,
    seen_order: VecDeque<String>,
    /// Kedalaman undo sebelum tulisan pertama sesi ini (checkpoint).
    checkpoint: Option<usize>,
    /// Revisi sesudah tulisan terakhir Bridge; edit manual mengubahnya.
    last_write_revision: Option<u64>,
    audit: Vec<String>,
}
impl Default for State {
    fn default() -> Self {
        State {
            phase: Phase::Off,
            relay_url: String::new(),
            project_id: String::new(),
            project_name: String::new(),
            permissions: Permissions::default(),
            device_token: None,
            session_id: None,
            seen: HashMap::new(),
            seen_order: VecDeque::new(),
            checkpoint: None,
            last_write_revision: None,
            audit: vec![],
        }
    }
}

pub struct Bridge {
    pub editor: Arc<Mutex<Editor>>,
    pub lib: Arc<Library>,
    state: Mutex<State>,
    cancel: AtomicBool,
}

impl Bridge {
    pub fn new(editor: Arc<Mutex<Editor>>, lib: Arc<Library>) -> Arc<Bridge> {
        Arc::new(Bridge {
            editor,
            lib,
            state: Mutex::new(State::default()),
            cancel: AtomicBool::new(false),
        })
    }
    pub fn phase(&self) -> Phase {
        self.state.lock().unwrap().phase.clone()
    }
    pub fn audit_lines(&self) -> Vec<String> {
        self.state.lock().unwrap().audit.clone()
    }
    fn set_phase(&self, p: Phase) {
        self.state.lock().unwrap().phase = p;
        self.lib.ping();
    }
    fn audit(&self, line: String) {
        let mut s = self.state.lock().unwrap();
        s.audit.push(line);
        if s.audit.len() > AUDIT_LIMIT {
            let extra = s.audit.len() - AUDIT_LIMIT;
            s.audit.drain(..extra);
        }
        drop(s);
        self.lib.ping();
    }

    /// Mulai sesi untuk satu project. Dipanggil poll loop sesudah pairing
    /// berhasil; juga dipakai tes tanpa jaringan.
    pub fn begin_session(&self, permissions: Permissions, project_id: &str, project_name: &str) {
        let mut s = self.state.lock().unwrap();
        s.permissions = permissions;
        s.project_id = project_id.into();
        s.project_name = project_name.into();
        s.seen.clear();
        s.seen_order.clear();
        s.checkpoint = None;
        s.last_write_revision = None;
        s.phase = Phase::Active;
        drop(s);
        self.audit(format!(
            "Sesi aktif untuk proyek \"{project_name}\" (izin: {})",
            permissions.to_list().join(", ")
        ));
    }

    /// Hubungkan Muse: buat pairing di relay, tunggu sesi, lalu long-poll.
    /// Hanya foreground; tidak ada layanan latar belakang.
    pub fn connect(
        self: &Arc<Self>,
        relay_url: &str,
        permissions: Permissions,
        project: &Project,
    ) -> Result<()> {
        let url = validate_relay_url(relay_url)?;
        if self.phase().busy() {
            bail!("Muse Bridge sudah aktif; hentikan dulu sebelum menghubungkan lagi");
        }
        self.cancel.store(false, Relaxed);
        {
            let mut s = self.state.lock().unwrap();
            s.relay_url = url;
            s.permissions = permissions;
            s.project_id = project.id.clone();
            s.project_name = project.name.clone();
            s.device_token = None;
            s.session_id = None;
            s.phase = Phase::Connecting;
        }
        self.lib.ping();
        let me = self.clone();
        std::thread::spawn(move || me.run());
        Ok(())
    }

    /// Hentikan: berhenti polling, tolak command berikutnya, dan minta relay
    /// membatalkan antrean. Berlaku seketika di perangkat ini.
    pub fn stop(&self) {
        self.terminate(false);
    }
    /// Cabut pairing: seperti Hentikan, tetapi sesi tidak bisa dilanjutkan.
    pub fn revoke(&self) {
        self.terminate(true);
    }
    fn terminate(&self, revoke: bool) {
        self.cancel.store(true, Relaxed);
        let (url, session_id, token) = {
            let mut s = self.state.lock().unwrap();
            s.phase = if revoke {
                Phase::Revoked
            } else {
                Phase::Stopped
            };
            (
                s.relay_url.clone(),
                s.session_id.clone(),
                s.device_token.clone(),
            )
        };
        self.audit(if revoke {
            "Pairing dicabut di perangkat ini".into()
        } else {
            "Dihentikan pengguna (Hentikan)".into()
        });
        self.lib.ping();
        if let (Some(id), Some(token)) = (session_id, token)
            && !url.is_empty()
        {
            let action = if revoke { "revoke" } else { "stop" };
            std::thread::spawn(move || {
                let _ = relay_call(
                    "POST",
                    &format!("{url}/v1/sessions/{id}/{action}"),
                    Some(&token),
                    Some(&json!({})),
                    15,
                );
            });
        }
    }

    fn run(&self) {
        match self.run_inner() {
            Ok(()) => {}
            Err(e) => {
                if !self.cancel.load(Relaxed) {
                    self.audit(format!("Bridge berhenti: {e:#}"));
                    self.set_phase(Phase::Failed(format!("{e:#}")));
                }
            }
        }
    }

    fn run_inner(&self) -> Result<()> {
        let (url, project_id, project_name, permissions) = {
            let s = self.state.lock().unwrap();
            (
                s.relay_url.clone(),
                s.project_id.clone(),
                s.project_name.clone(),
                s.permissions,
            )
        };
        // 1) Pairing: kode sekali pakai untuk project ini saja.
        let (status, v) = relay_call(
            "POST",
            &format!("{url}/v1/pairings"),
            None,
            Some(&json!({"project_id": project_id, "permissions": permissions.to_list()})),
            15,
        )?;
        if status != 201 {
            bail!("Relay menolak pairing ({status}): {}", error_text(&v));
        }
        let code = v["pairing_code"]
            .as_str()
            .ok_or_else(|| anyhow!("Relay tidak memberi kode pairing"))?
            .to_string();
        let device_token = v["device_token"]
            .as_str()
            .ok_or_else(|| anyhow!("Relay tidak memberi device token"))?
            .to_string();
        {
            let mut s = self.state.lock().unwrap();
            s.device_token = Some(device_token.clone());
            s.phase = Phase::Pairing(code);
        }
        self.audit("Kode pairing dibuat; menunggu Muse".into());
        self.lib.ping();

        // 2) Tunggu Muse menukar kode jadi sesi.
        let mut waited = 0u64;
        let session_id = loop {
            if self.cancel.load(Relaxed) {
                return Ok(());
            }
            let (status, v) = relay_call(
                "GET",
                &format!("{url}/v1/device/session"),
                Some(&device_token),
                None,
                15,
            )?;
            match status {
                200 => {
                    let state = v["state"].as_str().unwrap_or("");
                    if state == "revoked" {
                        self.set_phase(Phase::Revoked);
                        return Ok(());
                    }
                    if state == "stopped" {
                        self.set_phase(Phase::Stopped);
                        return Ok(());
                    }
                    // Izin yang ditegakkan adalah pilihan pengguna di sini,
                    // bukan klaim relay: relay tidak bisa memperluas izin.
                    break v["session_id"]
                        .as_str()
                        .ok_or_else(|| anyhow!("Relay tidak memberi session id"))?
                        .to_string();
                }
                404 => {
                    if waited >= PAIRING_WAIT_SECS {
                        bail!("Kode pairing kedaluwarsa sebelum dipakai Muse");
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    waited += 2;
                }
                _ => bail!(
                    "Relay menjawab {status} saat menunggu sesi: {}",
                    error_text(&v)
                ),
            }
        };
        self.state.lock().unwrap().session_id = Some(session_id.clone());
        self.begin_session(permissions, &project_id, &project_name);

        // 3) Long-poll command, eksekusi lokal, kirim hasil.
        let mut failures = 0u32;
        loop {
            if self.cancel.load(Relaxed) {
                return Ok(());
            }
            let next = relay_call(
                "GET",
                &format!("{url}/v1/sessions/{session_id}/next?timeout={POLL_TIMEOUT_SECS}"),
                Some(&device_token),
                None,
                POLL_TIMEOUT_SECS + 10,
            );
            let (status, v) = match next {
                Ok(x) => {
                    failures = 0;
                    x
                }
                Err(e) => {
                    failures += 1;
                    if failures > 10 {
                        return Err(e);
                    }
                    self.audit(format!("Jaringan relay putus ({failures}x), mencoba lagi"));
                    std::thread::sleep(Duration::from_secs(3));
                    continue;
                }
            };
            match status {
                200 => {
                    let result = self.dispatch(&v);
                    let (st, rv) = relay_call(
                        "POST",
                        &format!("{url}/v1/sessions/{session_id}/results"),
                        Some(&device_token),
                        Some(&result),
                        15,
                    )?;
                    if st == 403 {
                        self.audit("Sesi dicabut dari sisi relay; berhenti".into());
                        self.set_phase(Phase::Revoked);
                        return Ok(());
                    }
                    if !(200..300).contains(&st) {
                        self.audit(format!(
                            "Hasil command ditolak relay ({st}): {}",
                            error_text(&rv)
                        ));
                    }
                }
                204 => {} // kosong, poll lagi
                403 => {
                    self.audit("Sesi dicabut; semua command ditolak".into());
                    self.set_phase(Phase::Revoked);
                    return Ok(());
                }
                410 => {
                    self.audit("Sesi dihentikan/kedaluwarsa di relay".into());
                    if !self.cancel.load(Relaxed) {
                        self.set_phase(Phase::Stopped);
                    }
                    return Ok(());
                }
                _ => bail!("Relay menjawab {status} saat long-poll: {}", error_text(&v)),
            }
        }
    }

    /// Eksekusi satu envelope command dari relay dan buat envelope hasil.
    /// Semua gerbang (sesi aktif, project sama, izin, revisi, idempotency)
    /// ditegakkan di sini, di perangkat, apa pun kata relay.
    pub fn dispatch(&self, envelope: &Value) -> Value {
        let request_id = envelope["request_id"].as_str().unwrap_or("").to_string();
        let tool = envelope["tool"].as_str().unwrap_or("").to_string();
        let revision_now = self.editor.lock().unwrap().revision;
        let finish =
            |status: &str, result: Value, error: Option<String>, before: u64, after: u64| {
                json!({
                    "request_id": request_id,
                    "status": status,
                    "result": result,
                    "error": error,
                    "revision_before": before,
                    "revision_after": after,
                })
            };
        if request_id.is_empty() || tool.is_empty() {
            return finish(
                "rejected",
                Value::Null,
                Some("request_id dan tool wajib ada".into()),
                revision_now,
                revision_now,
            );
        }
        // Idempotency: request yang sama tidak dieksekusi dua kali.
        {
            let s = self.state.lock().unwrap();
            if let Some(prev) = s.seen.get(&request_id) {
                let mut replay = prev.clone();
                replay["result"]["replayed"] = json!(true);
                return replay;
            }
        }
        let (phase, permissions, bound_project) = {
            let s = self.state.lock().unwrap();
            (s.phase.clone(), s.permissions, s.project_id.clone())
        };
        let result = (|| -> Value {
            if phase != Phase::Active {
                return finish(
                    "rejected",
                    Value::Null,
                    Some(format!("sesi tidak aktif ({})", phase.status_text())),
                    revision_now,
                    revision_now,
                );
            }
            let Some(needed) = tool_permission(&tool) else {
                return finish(
                    "rejected",
                    Value::Null,
                    Some(format!("tool \"{tool}\" tidak dikenal")),
                    revision_now,
                    revision_now,
                );
            };
            if !permissions.has(needed) {
                return finish(
                    "rejected",
                    Value::Null,
                    Some(format!("izin '{needed}' tidak diberikan untuk sesi ini")),
                    revision_now,
                    revision_now,
                );
            }
            // Sesi terikat satu project; project lain = tolak (fail closed).
            {
                let e = self.editor.lock().unwrap();
                if e.project().id != bound_project {
                    return finish(
                        "rejected",
                        Value::Null,
                        Some("project aktif berbeda dari project pairing".into()),
                        revision_now,
                        revision_now,
                    );
                }
            }
            // Revision guard untuk tulisan: penulis basi tidak menimpa edit pengguna.
            if is_write_tool(&tool)
                && let Some(expected) = envelope["expected_revision"].as_u64()
                && expected != revision_now
            {
                return finish(
                    "conflict",
                    json!({"expected_revision": expected, "current_revision": revision_now}),
                    Some(format!(
                        "expected_revision {expected} != revisi sekarang {revision_now}; baca ulang timeline"
                    )),
                    revision_now,
                    revision_now,
                );
            }
            self.execute(
                &tool,
                &envelope["arguments"],
                permissions,
                &finish,
                revision_now,
            )
        })();
        self.audit(format!(
            "{tool} {} (revisi {} -> {})",
            result["status"].as_str().unwrap_or("?"),
            result["revision_before"].as_u64().unwrap_or(0),
            result["revision_after"].as_u64().unwrap_or(0)
        ));
        {
            let mut s = self.state.lock().unwrap();
            if !s.seen.contains_key(&request_id) {
                s.seen_order.push_back(request_id.clone());
                while s.seen_order.len() > SEEN_LIMIT {
                    if let Some(old) = s.seen_order.pop_front() {
                        s.seen.remove(&old);
                    }
                }
            }
            s.seen.insert(request_id, result.clone());
        }
        result
    }

    fn execute(
        &self,
        tool: &str,
        args: &Value,
        permissions: Permissions,
        finish: &dyn Fn(&str, Value, Option<String>, u64, u64) -> Value,
        revision_before: u64,
    ) -> Value {
        let consent = Consent {
            transcript: permissions.transcript,
            frames: false,
        };
        match tool {
            "get_session" => {
                let s = self.state.lock().unwrap();
                finish(
                    "ok",
                    json!({
                        "protocol_version": PROTOCOL_VERSION,
                        "project_id": s.project_id,
                        "project_name": s.project_name,
                        "revision": revision_before,
                        "permissions": permissions.to_list(),
                        "state": "active",
                    }),
                    None,
                    revision_before,
                    revision_before,
                )
            }
            "get_media" => {
                let p = self.editor.lock().unwrap().snapshot();
                finish(
                    "ok",
                    json!({"revision": revision_before, "media": describe_media(&p, &self.lib, consent)}),
                    None,
                    revision_before,
                    revision_before,
                )
            }
            "get_timeline" => {
                let p = self.editor.lock().unwrap().snapshot();
                // Waktu presisi tick di samping ringkasan detik describe_timeline.
                let precise: Vec<Value> = p
                    .tracks
                    .iter()
                    .flat_map(|t| {
                        t.clips.iter().map(move |c| {
                            json!({
                                "clip": c.id, "track": t.id,
                                "start_ticks": c.start, "end_ticks": c.end(),
                                "start": secs(c.start), "end": secs(c.end()),
                            })
                        })
                    })
                    .collect();
                finish(
                    "ok",
                    json!({
                        "revision": revision_before,
                        "ticks_per_second": TPS,
                        "timeline": describe_timeline(&p, consent),
                        "clips_precise": precise,
                    }),
                    None,
                    revision_before,
                    revision_before,
                )
            }
            "list_catalog" => finish(
                "ok",
                json!({
                    "revision": revision_before,
                    "commands": AGENT_COMMANDS.iter().map(|(n, d, e)| json!({"name": n, "description": d, "example": e})).collect::<Vec<_>>(),
                    "catalog_text": agent_names(),
                }),
                None,
                revision_before,
                revision_before,
            ),
            "apply_commands" | "apply_edit" | "delete_clips" => {
                let commands: Vec<Value> = match tool {
                    "apply_commands" => match args["commands"].as_array() {
                        Some(c) => c.clone(),
                        None => {
                            return finish(
                                "rejected",
                                Value::Null,
                                Some("arguments.commands harus array".into()),
                                revision_before,
                                revision_before,
                            );
                        }
                    },
                    "apply_edit" => vec![if args["command"].is_object() {
                        args["command"].clone()
                    } else {
                        args.clone()
                    }],
                    _ => vec![
                        json!({"cmd": "delete_clips", "clips": args["clips"].clone(), "ripple": args["ripple"].as_bool().unwrap_or(false)}),
                    ],
                };
                self.apply_batch(&commands, permissions, finish, revision_before)
            }
            "undo" | "redo" => {
                let mut e = self.editor.lock().unwrap();
                let done = if tool == "undo" { e.undo() } else { e.redo() };
                match done {
                    Some(label) => {
                        let after = e.revision;
                        drop(e);
                        self.note_write(after);
                        finish(
                            "ok",
                            json!({"label": label, "revision": after}),
                            None,
                            revision_before,
                            after,
                        )
                    }
                    None => finish(
                        "error",
                        Value::Null,
                        Some(format!("tidak ada yang bisa di-{tool}")),
                        revision_before,
                        revision_before,
                    ),
                }
            }
            "undo_session" => {
                let (checkpoint, last) = {
                    let s = self.state.lock().unwrap();
                    (s.checkpoint, s.last_write_revision)
                };
                let Some(checkpoint) = checkpoint else {
                    return finish(
                        "error",
                        Value::Null,
                        Some("belum ada checkpoint tulisan Bridge di sesi ini".into()),
                        revision_before,
                        revision_before,
                    );
                };
                // Edit manual sesudah tulisan Bridge terakhir: jangan ikut ter-undo.
                if last.is_some_and(|r| r != revision_before) {
                    return finish(
                        "conflict",
                        json!({"current_revision": revision_before, "last_bridge_revision": last}),
                        Some("timeline berubah di luar Bridge; undo_session ditolak".into()),
                        revision_before,
                        revision_before,
                    );
                }
                let mut e = self.editor.lock().unwrap();
                let mut n = 0usize;
                while e.undo_depth() > checkpoint && e.undo().is_some() {
                    n += 1;
                }
                let after = e.revision;
                drop(e);
                self.note_write(after);
                finish(
                    "ok",
                    json!({"undone": n, "revision": after}),
                    None,
                    revision_before,
                    after,
                )
            }
            // Preview/export belum diimplementasikan di prototype: gagal tertutup,
            // tidak pernah berpura-pura berhasil.
            "preview_frame" | "contact_sheet" | "request_export" => finish(
                "error",
                json!({"not_implemented": true}),
                Some(format!(
                    "{tool} belum tersedia di prototype Bridge; export tetap lewat tombol Ekspor di CanCut"
                )),
                revision_before,
                revision_before,
            ),
            _ => finish(
                "rejected",
                Value::Null,
                Some(format!("tool \"{tool}\" tidak dikenal")),
                revision_before,
                revision_before,
            ),
        }
    }

    fn note_write(&self, revision_after: u64) {
        self.state.lock().unwrap().last_write_revision = Some(revision_after);
        self.lib.ping();
    }

    /// Batch command agent: validasi izin + parse semuanya dulu, baru eksekusi
    /// satu per satu lewat Editor::apply; berhenti pada error pertama dan
    /// laporkan hasil parsial apa adanya.
    fn apply_batch(
        &self,
        commands: &[Value],
        permissions: Permissions,
        finish: &dyn Fn(&str, Value, Option<String>, u64, u64) -> Value,
        revision_before: u64,
    ) -> Value {
        if commands.is_empty() {
            return finish(
                "rejected",
                Value::Null,
                Some("batch kosong".into()),
                revision_before,
                revision_before,
            );
        }
        if commands.len() > MAX_BATCH {
            return finish(
                "rejected",
                Value::Null,
                Some(format!("batch melebihi {MAX_BATCH} command")),
                revision_before,
                revision_before,
            );
        }
        // Izin per command ditegakkan sebelum apa pun dieksekusi.
        for c in commands {
            match c["cmd"].as_str() {
                Some("delete_clips") if !permissions.delete => {
                    return finish(
                        "rejected",
                        Value::Null,
                        Some("izin 'delete' tidak diberikan untuk sesi ini".into()),
                        revision_before,
                        revision_before,
                    );
                }
                Some("auto_subtitle") if !permissions.transcript => {
                    return finish(
                        "rejected",
                        Value::Null,
                        Some("izin 'transcript' tidak diberikan untuk sesi ini".into()),
                        revision_before,
                        revision_before,
                    );
                }
                _ => {}
            }
        }
        let mut parsed = Vec::with_capacity(commands.len());
        for c in commands {
            match parse_agent_command(c) {
                Ok(cmd) => parsed.push(cmd),
                Err(e) => {
                    return finish(
                        "rejected",
                        Value::Null,
                        Some(format!("{e:#}")),
                        revision_before,
                        revision_before,
                    );
                }
            }
        }
        // Checkpoint sebelum tulisan pertama sesi ini.
        {
            let mut s = self.state.lock().unwrap();
            if s.checkpoint.is_none() {
                s.checkpoint = Some(self.editor.lock().unwrap().undo_depth());
            }
        }
        let sv = LibServices(self.lib.clone());
        let mut results = vec![];
        let mut first_error: Option<String> = None;
        for cmd in &parsed {
            let r = self.editor.lock().unwrap().apply(cmd, &sv);
            match r {
                Ok(v) => results.push(json!({"ok": true, "label": label(cmd), "result": v})),
                Err(e) => {
                    let msg = format!("{e:#}");
                    results.push(json!({"ok": false, "label": label(cmd), "error": msg}));
                    first_error = Some(msg);
                    break;
                }
            }
        }
        let after = self.editor.lock().unwrap().revision;
        if after != revision_before {
            self.note_write(after);
        }
        let status = if first_error.is_none() { "ok" } else { "error" };
        finish(
            status,
            json!({"results": results, "revision": after}),
            first_error,
            revision_before,
            after,
        )
    }
}

/// Relay harus HTTPS, kecuali loopback untuk simulator lokal Gate 0.
/// Pengalihan tidak diikuti supaya token tidak pindah ke alamat lain.
pub fn validate_relay_url(raw: &str) -> Result<String> {
    let url = raw.trim().trim_end_matches('/').to_string();
    if url.is_empty() {
        bail!("Alamat relay kosong");
    }
    let u: ureq::http::Uri = url
        .parse()
        .map_err(|_| anyhow!("Alamat relay tidak valid"))?;
    let scheme = u.scheme_str().unwrap_or("");
    let host = u.host().ok_or_else(|| anyhow!("Alamat relay tanpa host"))?;
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|i| i.is_loopback());
    if scheme != "https" && !(scheme == "http" && loopback) {
        bail!("Relay harus https:// (http hanya untuk relay lokal di perangkat ini)");
    }
    Ok(url)
}

fn error_text(v: &Value) -> String {
    v["error"]
        .as_str()
        .unwrap_or("tanpa keterangan")
        .to_string()
}

fn relay_call(
    method: &str,
    url: &str,
    token: Option<&str>,
    body: Option<&Value>,
    timeout_secs: u64,
) -> Result<(u16, Value)> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(url.starts_with("https://"))
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .build()
        .into();
    let r = match (method, body) {
        ("POST", Some(b)) => {
            let mut q = agent.post(url);
            if let Some(t) = token {
                q = q.header("authorization", format!("Bearer {t}"));
            }
            q.send_json(b)
        }
        _ => {
            let mut q = agent.get(url);
            if let Some(t) = token {
                q = q.header("authorization", format!("Bearer {t}"));
            }
            q.call()
        }
    };
    let mut r = r.map_err(|e| anyhow!("Tidak bisa terhubung ke relay: {e}"))?;
    let status = r.status().as_u16();
    let txt = r
        .body_mut()
        .with_config()
        .limit(4 << 20)
        .read_to_string()
        .unwrap_or_default();
    let v: Value = if txt.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&txt).unwrap_or(Value::Null)
    };
    Ok((status, v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::NoServices;

    fn make(name: &str, permissions: Permissions) -> (Arc<Bridge>, Arc<Mutex<Editor>>) {
        let editor = Arc::new(Mutex::new(Editor::new(Project::new("proyek-tes", "Tes"))));
        let dir =
            std::env::temp_dir().join(format!("cancut-bridge-test-{}-{name}", std::process::id()));
        let lib = Library::new(dir).unwrap();
        let bridge = Bridge::new(editor.clone(), lib);
        bridge.begin_session(permissions, "proyek-tes", "Tes");
        (bridge, editor)
    }
    fn env(
        request_id: &str,
        tool: &str,
        arguments: Value,
        expected_revision: Option<u64>,
    ) -> Value {
        json!({
            "protocol_version": 1,
            "request_id": request_id,
            "tool": tool,
            "arguments": arguments,
            "expected_revision": expected_revision,
        })
    }
    fn edit_perms() -> Permissions {
        Permissions {
            read: true,
            edit: true,
            ..Default::default()
        }
    }
    fn add_text(text: &str) -> Value {
        json!({"cmd": "add_text", "text": text, "start": 0, "duration": 2})
    }
    fn clips(editor: &Arc<Mutex<Editor>>) -> usize {
        editor.lock().unwrap().project().clips().count()
    }

    #[test]
    fn baca_timeline_tanpa_path() {
        let (b, _e) = make("baca", Permissions::default());
        let r = b.dispatch(&env("r1", "get_timeline", json!({}), None));
        assert_eq!(r["status"], "ok", "{r}");
        assert_eq!(r["revision_before"], 0);
        assert_eq!(r["revision_after"], 0);
        assert!(r["result"]["timeline"]["tracks"].is_array());
        let s = r.to_string();
        assert!(!s.contains("proyek-tes/") && !s.contains("\\\\"), "{s}");
        let r = b.dispatch(&env("r2", "get_session", json!({}), None));
        assert_eq!(r["result"]["permissions"], json!(["read"]));
        let r = b.dispatch(&env("r3", "list_catalog", json!({}), None));
        assert_eq!(
            r["result"]["commands"].as_array().unwrap().len(),
            AGENT_COMMANDS.len()
        );
    }

    #[test]
    fn edit_revision_guard_idempotency_dan_undo() {
        let (b, e) = make("edit", edit_perms());
        let req = env(
            "w1",
            "apply_commands",
            json!({"commands": [add_text("Halo")]}),
            Some(0),
        );
        let r = b.dispatch(&req);
        assert_eq!(r["status"], "ok", "{r}");
        assert_eq!(r["revision_after"], 1);
        assert_eq!(clips(&e), 1);
        // Replay request yang sama: tidak dieksekusi dua kali.
        let r = b.dispatch(&req);
        assert_eq!(r["result"]["replayed"], true, "{r}");
        assert_eq!(clips(&e), 1);
        // Penulis basi: konflik, timeline tidak berubah.
        let r = b.dispatch(&env(
            "w2",
            "apply_commands",
            json!({"commands": [add_text("Basi")]}),
            Some(0),
        ));
        assert_eq!(r["status"], "conflict", "{r}");
        assert_eq!(clips(&e), 1);
        // Undo dengan revisi yang benar.
        let r = b.dispatch(&env("w3", "undo", json!({}), Some(1)));
        assert_eq!(r["status"], "ok", "{r}");
        assert_eq!(clips(&e), 0);
    }

    #[test]
    fn izin_ditolak_gagal_tertutup() {
        let (b, e) = make("izin", Permissions::default());
        for (tool, args) in [
            ("apply_commands", json!({"commands": [add_text("X")]})),
            ("delete_clips", json!({"clips": [1]})),
            ("preview_frame", json!({"at": 0})),
            ("request_export", json!({})),
            ("shell", json!({})),
        ] {
            let r = b.dispatch(&env(tool, tool, args, None));
            assert_eq!(r["status"], "rejected", "{tool}: {r}");
        }
        assert_eq!(clips(&e), 0);
        // Izin preview diberikan pun prototype gagal tertutup, bukan pura-pura ok.
        let (b2, _e2) = make(
            "preview",
            Permissions {
                preview: true,
                export: true,
                ..Default::default()
            },
        );
        let r = b2.dispatch(&env("p1", "preview_frame", json!({"at": 0}), None));
        assert_eq!(r["status"], "error", "{r}");
        assert_eq!(r["result"]["not_implemented"], true);
        let r = b2.dispatch(&env("p2", "request_export", json!({}), None));
        assert_eq!(r["status"], "error", "{r}");
    }

    #[test]
    fn command_di_luar_allowlist_dan_delete_tanpa_izin() {
        let (b, e) = make("allowlist", edit_perms());
        // remove_media tidak ada di AGENT_COMMANDS: seluruh batch ditolak.
        let r = b.dispatch(&env(
            "a1",
            "apply_commands",
            json!({"commands": [{"cmd": "remove_media", "media": 1}]}),
            Some(0),
        ));
        assert_eq!(r["status"], "rejected", "{r}");
        // delete_clips di dalam batch tanpa izin delete: add_text tidak ikut jalan.
        let r = b.dispatch(&env(
            "a2",
            "apply_commands",
            json!({"commands": [add_text("Halo"), {"cmd": "delete_clips", "clips": [1]}]}),
            Some(0),
        ));
        assert_eq!(r["status"], "rejected", "{r}");
        assert_eq!(clips(&e), 0);
        assert_eq!(e.lock().unwrap().revision, 0);
    }

    #[test]
    fn hentikan_dan_cabut_menolak_semua() {
        let (b, _e) = make("stop", edit_perms());
        b.stop();
        let r = b.dispatch(&env("s1", "get_timeline", json!({}), None));
        assert_eq!(r["status"], "rejected", "{r}");
        let r = b.dispatch(&env(
            "s2",
            "apply_commands",
            json!({"commands": [add_text("X")]}),
            None,
        ));
        assert_eq!(r["status"], "rejected", "{r}");
        b.begin_session(edit_perms(), "proyek-tes", "Tes");
        b.revoke();
        let r = b.dispatch(&env("s3", "get_timeline", json!({}), None));
        assert_eq!(r["status"], "rejected", "{r}");
        assert_eq!(b.phase(), Phase::Revoked);
    }

    #[test]
    fn undo_session_dan_edit_manual() {
        let (b, e) = make("undo-session", edit_perms());
        let r = b.dispatch(&env(
            "u1",
            "apply_commands",
            json!({"commands": [add_text("Satu"), add_text("Dua")]}),
            Some(0),
        ));
        assert_eq!(r["status"], "ok", "{r}");
        assert_eq!(clips(&e), 2);
        let rev = e.lock().unwrap().revision;
        let r = b.dispatch(&env("u2", "undo_session", json!({}), Some(rev)));
        assert_eq!(r["status"], "ok", "{r}");
        assert_eq!(clips(&e), 0);
        // Edit manual sesudah tulisan Bridge: undo_session harus konflik.
        let rev = e.lock().unwrap().revision;
        let r = b.dispatch(&env(
            "u3",
            "apply_commands",
            json!({"commands": [add_text("Bridge")]}),
            Some(rev),
        ));
        assert_eq!(r["status"], "ok", "{r}");
        let cmd = parse_agent_command(&add_text("Manual")).unwrap();
        e.lock().unwrap().apply(&cmd, &NoServices).unwrap();
        let rev = e.lock().unwrap().revision;
        let r = b.dispatch(&env("u4", "undo_session", json!({}), Some(rev)));
        assert_eq!(r["status"], "conflict", "{r}");
        assert_eq!(clips(&e), 2);
    }

    #[test]
    fn relay_url_harus_https_atau_loopback() {
        assert!(validate_relay_url("https://relay.example.com/").is_ok());
        assert!(validate_relay_url("http://127.0.0.1:8765").is_ok());
        assert!(validate_relay_url("http://localhost:8765").is_ok());
        assert!(validate_relay_url("http://relay.example.com").is_err());
        assert!(validate_relay_url("").is_err());
        assert!(validate_relay_url("bukan url").is_err());
    }
}
