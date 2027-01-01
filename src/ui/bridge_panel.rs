//! Panel Muse Bridge (prototype): pairing project-scoped ke relay,
//! izin bertingkat, tombol Hentikan, dan log audit lokal.
//! Default mati; tidak ada koneksi sebelum pengguna menekan Hubungkan Muse.
use super::App;
use super::theme::{bold, pal, wide};
use crate::bridge::{Permissions, Phase};
use eframe::egui::{self, RichText};
use egui_phosphor::regular as ic;

pub struct BridgeUi {
    pub permissions: Permissions,
}
impl Default for BridgeUi {
    fn default() -> Self {
        BridgeUi {
            permissions: Permissions::default(),
        }
    }
}

impl App {
    pub(crate) fn bridge_section(&mut self, ui: &mut egui::Ui) {
        let c = pal(ui.ctx());
        let phase = self.bridge.phase();
        let busy = phase.busy();
        ui.separator();
        ui.label(bold("Muse Bridge (prototype)").size(16.0));
        ui.label(
            RichText::new(
                "Hubungkan Muse ke proyek yang sedang terbuka ini lewat relay. \
                 Muse memakai tool editing terstruktur, bukan menekan layar. \
                 Sesi hanya untuk proyek ini dan berhenti kapan pun Anda menekan Hentikan.",
            )
            .color(c.dim)
            .small(),
        );
        ui.add_space(4.0);
        ui.label("Alamat relay");
        let r = ui.add_enabled(
            !busy,
            egui::TextEdit::singleline(&mut self.settings.bridge_relay_url)
                .desired_width(f32::INFINITY)
                .hint_text("https://relay… (http hanya untuk relay lokal)"),
        );
        if r.lost_focus() {
            self.save_settings();
        }
        ui.add_space(4.0);
        ui.label(bold("Izin sesi ini"));
        let p = &mut self.bridge_ui.permissions;
        ui.add_enabled_ui(!busy, |ui| {
            ui.checkbox(&mut p.read, "Baca media, timeline, dan katalog");
            ui.checkbox(&mut p.edit, "Edit timeline (command agent, bisa di-undo)");
            ui.checkbox(&mut p.delete, "Hapus klip");
            ui.checkbox(
                &mut p.preview,
                "Preview frame (belum tersedia di prototype)",
            );
            ui.checkbox(
                &mut p.transcript,
                "Teks transkrip/subtitle dan subtitle otomatis",
            );
            ui.checkbox(
                &mut p.export,
                "Minta export (belum tersedia; export tetap persetujuan Anda)",
            );
        });
        ui.label(
            RichText::new("Tanpa centang edit, Muse hanya membaca. Path file tidak pernah dikirim; media hanya dikenal lewat ID.")
                .color(c.dim)
                .small(),
        );
        ui.add_space(6.0);
        match &phase {
            Phase::Pairing(code) => {
                ui.label(bold("Kode pairing untuk Muse").size(15.0));
                ui.label(RichText::new(code).size(28.0).color(c.accent));
                ui.label(
                    RichText::new("Kode sekali pakai, berumur pendek, hanya untuk proyek ini.")
                        .color(c.dim)
                        .small(),
                );
            }
            _ => {}
        }
        ui.label(RichText::new(phase.status_text()).color(match &phase {
            Phase::Active => c.ok,
            Phase::Failed(_) | Phase::Revoked => c.danger,
            _ => c.dim,
        }));
        ui.add_space(4.0);
        if busy {
            // Hentikan selalu terlihat selama sesi aktif.
            if wide(ui, true, &format!("{} Hentikan", ic::STOP)) {
                self.bridge.stop();
            }
            if ui.button("Cabut pairing").clicked() {
                self.bridge.revoke();
            }
        } else if wide(
            ui,
            self.in_project && !self.settings.bridge_relay_url.trim().is_empty(),
            "Hubungkan Muse",
        ) {
            let url = self.settings.bridge_relay_url.clone();
            let permissions = self.bridge_ui.permissions;
            let project = self.p.clone();
            if let Err(e) = self.bridge.connect(&url, permissions, &project) {
                self.fail(format!("{e:#}"));
            }
        }
        if !self.in_project {
            ui.label(
                RichText::new("Buka proyek dulu; Bridge terikat ke proyek yang sedang terbuka.")
                    .color(c.dim)
                    .small(),
            );
        }
        let audit = self.bridge.audit_lines();
        if !audit.is_empty() {
            ui.add_space(6.0);
            ui.label(bold("Log Bridge"));
            for line in audit.iter().rev().take(30) {
                ui.label(RichText::new(line).color(c.dim).small());
            }
        }
        ui.add_space(8.0);
    }
}
