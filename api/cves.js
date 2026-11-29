const CVE_STORAGE_KEY = 'cve_monitor_seen_ids';

class CveAutoTracker {
  constructor(apiBase = '') {
    this.apiBase = apiBase;
    this.seenIds = new Set(JSON.parse(localStorage.getItem(CVE_STORAGE_KEY) || '[]'));
    this.data = null;
  }

  // 1. Jalankan tracking otomatis (load awal + SSE real-time)
  async start() {
    await this.fetchLatest();
    this.connectSse();
  }

  // 2. Ambil data JSON dari endpoint C# Anda
  async fetchLatest() {
    try {
      const res = await fetch(`${this.apiBase}/api/cves`);
      const payload = await res.json();
      this.processDiff(payload);
    } catch (err) {
      console.error('[CVE Tracker] Gagal mengambil data:', err);
    }
  }

  // 3. Dengarkan event sync_start & sync_complete dari Program.cs
  connectSse() {
    const evtSource = new EventSource(`${this.apiBase}/api/events`);

    evtSource.addEventListener('sync_start', (e) => {
      const info = JSON.parse(e.data);
      console.log(`[Sync] Mulai sinkronisasi pada ${info.timestamp}`);
      this.onSyncStatusChange?.('syncing');
    });

    evtSource.addEventListener('sync_complete', async (e) => {
      const info = JSON.parse(e.data);
      console.log('[Sync] Selesai. Statistik terbaru:', info.stats);
      await this.fetchLatest();
      this.onSyncStatusChange?.('idle');
    });

    evtSource.onerror = () => {
      console.warn('[SSE] Koneksi terputus, mencoba menghubungkan ulang...');
    };
  }

  // 4. Deteksi CVE baru & perubahan status CISA KEV secara otomatis
  processDiff(payload) {
    const newCves = [];
    const records = payload.records || [];

    for (const item of records) {
      const uniqueKey = `${item.sourceId}:${item.cveId}`;
      if (!this.seenIds.has(uniqueKey)) {
        item.isNew = true;
        newCves.push(item);
        this.seenIds.add(uniqueKey);
      } else {
        item.isNew = false;
      }
    }

    // Simpan state CVE yang sudah pernah dilihat ke browser
    localStorage.setItem(CVE_STORAGE_KEY, JSON.stringify([...this.seenIds]));
    this.data = payload;

    // Trigger callback ke UI / notifikasi
    this.onUpdate?.({
      sources: payload.sources,
      stats: payload.stats,
      records,
      newCves
    });

    if (newCves.length > 0) {
      this.notifyNewCves(newCves);
    }
  }

  // 5. Notifikasi otomatis jika ada CVE Critical atau masuk katalog CISA KEV
  notifyNewCves(newCves) {
    const urgent = newCves.filter(c => c.isKev || c.severity === 'Critical');
    if (urgent.length > 0) {
      console.warn(`[ALERT] Ditemukan ${urgent.length} CVE Critical/KEV baru!`, urgent);
    }
  }
}

// --- Contoh Penggunaan ---
const tracker = new CveAutoTracker();

tracker.onUpdate = ({ sources, stats, records, newCves }) => {
  console.log(`Total CVE: ${stats.total} | KEV: ${stats.kevOrExploited} | Baru: ${newCves.length}`);
  // Panggil fungsi render tabel / chart dashboard Anda di sini
};

tracker.start();
