(() => {
  const PRODUCTS = [
    {
      key: 'rhel',
      name: 'Red Hat Enterprise Linux',
      vendor: 'access.redhat.com',
      group: 'os',
      versions: ['RHEL 7', 'RHEL 8', 'RHEL 9', 'RHEL 10']
    },
    {
      key: 'windows-server',
      name: 'Windows Server',
      vendor: 'api.msrc.microsoft.com',
      group: 'os',
      versions: ['2016', '2019', '2022', '2025']
    },
    { key: 'sql-server',name: 'Microsoft SQL Server', vendor: 'api.msrc.microsoft.com', group: 'app', versions: ['SQL 2016', 'SQL 2017', 'SQL 2019', 'SQL 2022'] },
    {
      key: 'solaris',
      name: 'Oracle Solaris 11.4',
      vendor: 'oracle.com/security-alerts',
      group: 'os',
      versions: ['Solaris 11.4']
    },
    {
      key: 'oracle-linux',
      name: 'Oracle Linux',
      vendor: 'linux.oracle.com/security/oval',
      group: 'os',
      versions: ['OL 8', 'OL 9']
    },
    {
      key: 'oracle-db',
      name: 'Oracle Database',
      vendor: 'oracle.com/security-alerts',
      group: 'app',
      versions: ['19.', '21.', '23.']
    },
    {
      key: 'postgresql',
      name: 'PostgreSQL',
      vendor: 'postgresql.org/support/security',
      group: 'app',
      versions: ['PG 15', 'PG 16', 'PG 17', 'PG 18']
    },
    {
      key: 'weblogic',
      name: 'Oracle WebLogic Server',
      vendor: 'oracle.com/security-alerts',
      group: 'app',
      versions: ['12.2.1.4', '14.1.1', '14.1.2', '15.1.1']
    },
    {
      key: 'java-jdk',
      name: 'Java / JDK',
      vendor: 'Oracle Java SE & Red Hat OpenJDK',
      group: 'app',
      versions: ['11.', '17.', '21.', '25.', 'OpenJDK']
    }
  ];

  const state = {
    allItems: [],
    filteredItems: [],
    sources: [],
    stats: {},
    product: 'all',
    version: 'all',
    category: 'all',
    severity: 'all',
    kevOnly: false,
    search: '',
    sortBy: 'date',
    page: 1,
    pageSize: 60
  };

  const els = {
    sseStatus: document.getElementById('sseStatus'),
    sseLabel: document.getElementById('sseLabel'),
    liveTicker: document.getElementById('liveTicker'),
    sourcesGrid: document.getElementById('sourcesGrid'),
    osGrid: document.getElementById('osGrid'),
    appGrid: document.getElementById('appGrid'),
    kpiTotal: document.getElementById('kpiTotal'),
    kpiCritical: document.getElementById('kpiCritical'),
    kpiHigh: document.getElementById('kpiHigh'),
    kpiKev: document.getElementById('kpiKev'),
    kpiScope: document.getElementById('kpiScope'),
    lastUpdatedLabel: document.getElementById('lastUpdatedLabel'),
    severityBar: document.getElementById('severityBar'),
    severityLegend: document.getElementById('severityLegend'),
    searchInput: document.getElementById('searchInput'),
    filterCategory: document.getElementById('filterCategory'),
    filterSeverity: document.getElementById('filterSeverity'),
    sortSelect: document.getElementById('sortSelect'),
    filterKev: document.getElementById('filterKev'),
    activeFilters: document.getElementById('activeFilters'),
    cveTableBody: document.getElementById('cveTableBody'),
    paginationInfo: document.getElementById('paginationInfo'),
    btnPrevPage: document.getElementById('btnPrevPage'),
    btnNextPage: document.getElementById('btnNextPage'),
    refreshInterval: document.getElementById('refreshInterval'),
    drawerBackdrop: document.getElementById('drawerBackdrop'),
    detailDrawer: document.getElementById('detailDrawer'),
    drawerCveId: document.getElementById('drawerCveId'),
    drawerBadges: document.getElementById('drawerBadges'),
    drawerBody: document.getElementById('drawerBody')
  };

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function setTicker(msg) {
    const now = new Date().toLocaleTimeString();
    els.liveTicker.textContent = `[${now}] ${msg}`;
  }

  async function fetchInitialData() {
    try {
      const [srcRes, cveRes] = await Promise.all([
        fetch('/api/sources'),
        fetch('/api/cves')
      ]);
      const srcJson = await srcRes.json();
      const cveJson = await cveRes.json();
      state.sources = srcJson.sources || [];
      state.stats = cveJson.stats || srcJson.stats || {};
      state.allItems = cveJson.items || [];
      renderSources();
      renderProductCards();
      applyFiltersAndRender();
      els.lastUpdatedLabel.textContent = 'Synced ' + new Date().toLocaleTimeString();
    } catch (err) {
      setTicker('Error loading data: ' + err.message);
    }
  }

  function connectSse() {
    const es = new EventSource('/api/events');
    es.onopen = () => {
      els.sseStatus.classList.remove('disconnected');
      els.sseLabel.textContent = 'Live Stream Active';
    };
    es.onerror = () => {
      els.sseStatus.classList.add('disconnected');
      els.sseLabel.textContent = 'Reconnecting...';
    };
    es.addEventListener('snapshot', (e) => {
      const data = JSON.parse(e.data);
      if (data.sources) {
        state.sources = data.sources;
        renderSources();
      }
      if (data.stats) {
        state.stats = data.stats;
        renderProductCards();
      }
    });
    es.addEventListener('source_status', (e) => {
      const st = JSON.parse(e.data);
      const idx = state.sources.findIndex(s => s.SourceId === st.SourceId);
      if (idx >= 0) state.sources[idx] = st;
      else state.sources.push(st);
      renderSources();
      setTicker(`${st.Name}: ${st.Status.toUpperCase()} — ${st.Message || ''}`);
    });
    es.addEventListener('new_cves', (e) => {
      const info = JSON.parse(e.data);
      setTicker(`New advisories detected from ${info.sourceId}: +${info.count} records`);
    });
    es.addEventListener('sync_complete', () => {
      setTicker('Live refresh completed across all principal vendor websites');
      fetchInitialData();
    });
  }

  function renderSources() {
    els.sourcesGrid.innerHTML = state.sources.map(s => {
      const st = (s.Status || 'idle').toLowerCase();
      const badgeCls = st === 'ok' ? 'status-ok' : st === 'syncing' ? 'status-syncing' : st === 'error' ? 'status-error' : 'status-idle';
      const syncTime = s.LastSyncUtc ? new Date(s.LastSyncUtc).toLocaleTimeString() : 'Pending';
      return `
        <div class="source-card">
          <div class="source-top">
            <a class="source-name" href="${esc(s.VendorUrl)}" target="_blank" rel="noopener">${esc(s.Name)}</a>
            <span class="status-badge ${badgeCls}">${esc(st)}</span>
          </div>
          <div class="source-meta">
            <span><strong>${Number(s.RecordCount || 0).toLocaleString()}</strong> records</span>
            <span>${s.LatencyMs ? s.LatencyMs + ' ms' : '—'}</span>
          </div>
          <div class="source-actions">
            <span title="${esc(s.Message || '')}">Last sync: ${esc(syncTime)}</span>
            <button class="mini-sync" data-sync="${esc(s.SourceId)}">Sync Now</button>
          </div>
        </div>`;
    }).join('');

    els.sourcesGrid.querySelectorAll('[data-sync]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const sid = btn.getAttribute('data-sync');
        setTicker(`Triggering live sync for ${sid}...`);
        await fetch('/api/refresh?source=' + encodeURIComponent(sid));
        setTimeout(fetchInitialData, 2500);
      });
    });
  }

  function renderProductCards() {
    const byProd = (state.stats && state.stats.byProduct) || {};
    const buildCard = (p) => {
      const count = byProd[p.key] || 0;
      const isActive = state.product === p.key;
      const chips = p.versions.map(v => {
        const chipActive = isActive && state.version === v;
        return `<span class="ver-chip ${chipActive ? 'active' : ''}" data-product="${p.key}" data-version="${esc(v)}">${esc(v)}</span>`;
      }).join('');
      return `
        <div class="product-card ${isActive ? 'active' : ''}" data-select-product="${p.key}">
          <div class="product-head">
            <div>
              <div class="product-title">${esc(p.name)}</div>
              <div class="product-vendor">${esc(p.vendor)}</div>
            </div>
            <div class="product-count">${count}</div>
          </div>
          <div class="version-chips">${chips}</div>
        </div>`;
    };

    els.osGrid.innerHTML = PRODUCTS.filter(p => p.group === 'os').map(buildCard).join('');
    els.appGrid.innerHTML = PRODUCTS.filter(p => p.group === 'app').map(buildCard).join('');

    document.querySelectorAll('[data-select-product]').forEach(card => {
      card.addEventListener('click', (e) => {
        if (e.target.closest('[data-version]')) return;
        const pk = card.getAttribute('data-select-product');
        if (state.product === pk && state.version === 'all') {
          state.product = 'all';
        } else {
          state.product = pk;
          state.version = 'all';
        }
        state.page = 1;
        renderProductCards();
        applyFiltersAndRender();
      });
    });

    document.querySelectorAll('[data-version]').forEach(chip => {
      chip.addEventListener('click', (e) => {
        e.stopPropagation();
        const pk = chip.getAttribute('data-product');
        const ver = chip.getAttribute('data-version');
        if (state.product === pk && state.version === ver) {
          state.version = 'all';
        } else {
          state.product = pk;
          state.version = ver;
        }
        state.page = 1;
        renderProductCards();
        applyFiltersAndRender();
      });
    });
  }

  function sevRank(sev) {
    switch (sev) {
      case 'Critical': return 4;
      case 'High': return 3;
      case 'Medium': return 2;
      case 'Low': return 1;
      default: return 0;
    }
  }

  function applyFiltersAndRender() {
    const q = state.search.trim().toLowerCase();
    let list = state.allItems.filter(r => {
      if (state.product !== 'all' && r.ProductKey !== state.product) return false;
      if (state.category !== 'all' && r.Category !== state.category) return false;
      if (state.severity !== 'all' && r.NormalizedSeverity !== state.severity) return false;
      if (state.kevOnly && !(r.IsKev || r.VendorExploited)) return false;
      if (state.version !== 'all') {
        const vers = r.Versions || [];
        const matchVer = vers.some(v => v.toLowerCase().includes(state.version.toLowerCase()));
        if (!matchVer) return false;
      }
      if (q) {
        const hay = [
          r.CveId, r.Title, r.Description, r.ComponentOrPackage, r.FixedVersion,
          r.ProductName, ...(r.Versions || []), ...(r.Advisories || [])
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    list.sort((a, b) => {
      if (state.sortBy === 'cvss') {
        const diff = (b.CvssScore || 0) - (a.CvssScore || 0);
        if (diff !== 0) return diff;
      } else if (state.sortBy === 'severity') {
        const diff = sevRank(b.NormalizedSeverity) - sevRank(a.NormalizedSeverity);
        if (diff !== 0) return diff;
      }
      const dCmp = (b.PublishedDate || '').localeCompare(a.PublishedDate || '');
      if (dCmp !== 0) return dCmp;
      return (b.CvssScore || 0) - (a.CvssScore || 0);
    });

    state.filteredItems = list;
    renderKpisAndAnalytics();
    renderActiveFilterPills();
    renderTable();
  }

  function renderKpisAndAnalytics() {
    const list = state.filteredItems;
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Unknown: 0 };
    let kev = 0;
    for (const r of list) {
      const s = r.NormalizedSeverity || 'Unknown';
      counts[s] = (counts[s] || 0) + 1;
      if (r.IsKev || r.VendorExploited) kev++;
    }

    els.kpiTotal.textContent = list.length.toLocaleString();
    els.kpiCritical.textContent = counts.Critical.toLocaleString();
    els.kpiHigh.textContent = counts.High.toLocaleString();
    els.kpiKev.textContent = kev.toLocaleString();

    const prodObj = PRODUCTS.find(p => p.key === state.product);
    els.kpiScope.textContent = prodObj
      ? (state.version !== 'all' ? `${prodObj.name} (${state.version})` : prodObj.name)
      : 'Across all 8 monitored targets';

    const total = Math.max(1, list.length);
    const order = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];
    els.severityBar.innerHTML = order.map(k => {
      const pct = (counts[k] / total) * 100;
      return pct > 0 ? `<div class="sev-seg seg-${k}" style="width:${pct.toFixed(2)}%" title="${k}: ${counts[k]}"></div>` : '';
    }).join('');

    const colors = { Critical: '#ef4444', High: '#f97316', Medium: '#eab308', Low: '#22c55e', Unknown: '#64748b' };
    els.severityLegend.innerHTML = order.map(k => `
      <span class="legend-item">
        <span class="legend-dot" style="background:${colors[k]}"></span>
        <span>${k}: <strong>${counts[k]}</strong></span>
      </span>`).join('');
  }

  function renderActiveFilterPills() {
    const pills = [];
    if (state.product !== 'all') pills.push({ label: 'Product: ' + state.product, clear: () => { state.product = 'all'; state.version = 'all'; } });
    if (state.version !== 'all') pills.push({ label: 'Version: ' + state.version, clear: () => { state.version = 'all'; } });
    if (state.category !== 'all') pills.push({ label: 'Category: ' + state.category, clear: () => { state.category = 'all'; els.filterCategory.value = 'all'; } });
    if (state.severity !== 'all') pills.push({ label: 'Severity: ' + state.severity, clear: () => { state.severity = 'all'; els.filterSeverity.value = 'all'; } });
    if (state.kevOnly) pills.push({ label: 'Exploited / KEV Only', clear: () => { state.kevOnly = false; els.filterKev.checked = false; } });
    if (state.search.trim()) pills.push({ label: `Search: "${state.search.trim()}"`, clear: () => { state.search = ''; els.searchInput.value = ''; } });

    els.activeFilters.innerHTML = pills.map((p, i) => `
      <span class="filter-pill">${esc(p.label)} <button data-pill="${i}" aria-label="Remove filter">&times;</button></span>
    `).join('');

    els.activeFilters.querySelectorAll('[data-pill]').forEach(btn => {
      btn.addEventListener('click', () => {
        pills[Number(btn.getAttribute('data-pill'))].clear();
        state.page = 1;
        renderProductCards();
        applyFiltersAndRender();
      });
    });
  }

  function renderTable() {
    const total = state.filteredItems.length;
    const totalPages = Math.max(1, Math.ceil(total / state.pageSize));
    if (state.page > totalPages) state.page = totalPages;

    const start = (state.page - 1) * state.pageSize;
    const pageRows = state.filteredItems.slice(start, start + state.pageSize);

    if (pageRows.length === 0) {
      els.cveTableBody.innerHTML = `<tr><td colspan="7" class="empty-state">No CVEs match your current filters.</td></tr>`;
    } else {
      els.cveTableBody.innerHTML = pageRows.map((r, idx) => {
        const sev = r.NormalizedSeverity || 'Unknown';
        const scoreStr = r.CvssScore != null ? Number(r.CvssScore).toFixed(1) : '—';
        const vers = (r.Versions || []).slice(0, 4).map(v => `<span class="mini-tag">${esc(v)}</span>`).join('');
        const moreVers = (r.Versions || []).length > 4 ? `<span class="mini-tag">+${r.Versions.length - 4}</span>` : '';
        const kevHtml = (r.IsKev || r.VendorExploited)
          ? `<div><span class="kev-tag">${r.IsKev ? 'CISA KEV' : 'EXPLOITED'}</span></div>` : '';
        return `
          <tr data-row-idx="${start + idx}">
            <td class="cve-id-cell">${esc(r.CveId)}${kevHtml}</td>
            <td><span class="sev-badge sev-${esc(sev)}">${esc(r.Severity || sev)} · ${scoreStr}</span></td>
            <td>
              <div><strong>${esc(r.ProductName)}</strong></div>
              <div class="tag-list">${vers}${moreVers}</div>
            </td>
            <td>${esc(r.ComponentOrPackage || '—')}</td>
            <td>
              <div>${esc(r.FixedVersion || '—')}</div>
              <div class="muted">${esc((r.Advisories || []).slice(0, 2).join(', '))}</div>
            </td>
            <td style="white-space:nowrap">${esc(r.PublishedDate || '—')}</td>
            <td><div class="summary-cell">${esc(r.Title || r.Description)}</div></td>
          </tr>`;
      }).join('');

      els.cveTableBody.querySelectorAll('tr[data-row-idx]').forEach(tr => {
        tr.addEventListener('click', () => {
          const item = state.filteredItems[Number(tr.getAttribute('data-row-idx'))];
          if (item) openDrawer(item);
        });
      });
    }

    const from = total === 0 ? 0 : start + 1;
    const to = Math.min(total, start + state.pageSize);
    els.paginationInfo.textContent = `Showing ${from}–${to} of ${total.toLocaleString()} CVEs (Page ${state.page} of ${totalPages})`;
    els.btnPrevPage.disabled = state.page <= 1;
    els.btnNextPage.disabled = state.page >= totalPages;
  }

  async function openDrawer(item) {
    const sev = item.NormalizedSeverity || 'Unknown';
    els.drawerCveId.textContent = item.CveId;
    els.drawerBadges.innerHTML = `
      <span class="sev-badge sev-${esc(sev)}">${esc(item.Severity || sev)} ${item.CvssScore != null ? '(' + item.CvssScore + ')' : ''}</span>
      <span class="mini-tag">${esc(item.ProductName)}</span>
      ${item.IsKev ? '<span class="kev-tag">CISA KEV</span>' : ''}
      ${item.VendorExploited ? '<span class="kev-tag">VENDOR EXPLOITED</span>' : ''}
    `;

    const kevBox = (item.IsKev || item.VendorExploited) ? `
      <div class="kev-alert">
        <strong>Active Exploitation Alert</strong>
        <div>${item.IsKev ? 'Listed in CISA Known Exploited Vulnerabilities (KEV).' : 'Flagged as actively exploited by vendor.'}</div>
        ${item.KevDueDate ? `<div>Due Date: <strong>${esc(item.KevDueDate)}</strong></div>` : ''}
        ${item.KevNotes ? `<div style="margin-top:4px">${esc(item.KevNotes)}</div>` : ''}
      </div>` : '';

    els.drawerBody.innerHTML = `
      ${kevBox}
      <div class="drawer-section">
        <h3>Official Vendor Summary</h3>
        <div>${esc(item.Description || item.Title)}</div>
      </div>

      <div class="drawer-section">
        <h3>Metadata &amp; Remediation</h3>
        <div class="kv-grid">
          <div class="kv-key">Principal Source</div><div><a href="${esc(item.SourceUrl)}" target="_blank" rel="noopener" style="color:var(--accent)">${esc(item.SourceName)}</a></div>
          <div class="kv-key">Affected Versions</div><div>${esc((item.Versions || []).join(', ') || '—')}</div>
          <div class="kv-key">Component / Pkg</div><div>${esc(item.ComponentOrPackage || '—')}</div>
          <div class="kv-key">Fix / Advisory</div><div>${esc(item.FixedVersion || '—')}</div>
          <div class="kv-key">Advisories</div><div>${esc((item.Advisories || []).join(', ') || '—')}</div>
          <div class="kv-key">CVSS Vector</div><div style="font-family:var(--mono);font-size:12px">${esc(item.CvssVector || '—')}</div>
          <div class="kv-key">Published</div><div>${esc(item.PublishedDate || '—')}</div>
        </div>
      </div>

      <div class="drawer-section" id="nvdEnrichSection">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <h3 style="margin:0">Live NVD 2.0 Cross-Reference</h3>
          <button class="mini-sync" id="btnEnrichNvd">Fetch NVD Details</button>
        </div>
        <div id="nvdEnrichBody" class="muted" style="margin-top:8px">Click "Fetch NVD Details" to query NIST NVD 2.0 live for CWEs and official references.</div>
      </div>
    `;

    document.getElementById('btnEnrichNvd').addEventListener('click', async () => {
      const box = document.getElementById('nvdEnrichBody');
      box.textContent = 'Querying services.nvd.nist.gov...';
      try {
        const res = await fetch('/api/cve/' + encodeURIComponent(item.CveId));
        const data = await res.json();
        if (data.nvdError) {
          box.textContent = 'NVD lookup note: ' + data.nvdError;
          return;
        }
        const refs = (data.references || []).map(u => `<li><a href="${esc(u)}" target="_blank" rel="noopener">${esc(u)}</a></li>`).join('');
        box.innerHTML = `
          <div class="kv-grid">
            <div class="kv-key">NVD Status</div><div>${esc(data.nvdStatus || '—')}</div>
            <div class="kv-key">CWE(s)</div><div>${esc((data.cwes || []).join(', ') || '—')}</div>
            <div class="kv-key">Last Modified</div><div>${esc(data.nvdLastModified || '—')}</div>
          </div>
          ${refs ? `<ul class="ref-list">${refs}</ul>` : ''}`;
      } catch (e) {
        box.textContent = 'Lookup failed: ' + e.message;
      }
    });

    els.drawerBackdrop.classList.add('open');
    els.detailDrawer.classList.add('open');
  }

  function closeDrawer() {
    els.drawerBackdrop.classList.remove('open');
    els.detailDrawer.classList.remove('open');
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function exportCsv() {
    const headers = ['CVE', 'Product', 'Versions', 'Severity', 'CVSS', 'Component', 'Fix', 'Published', 'KEV', 'SourceUrl', 'Title'];
    const csvCell = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const rows = state.filteredItems.map(r => [
      r.CveId, r.ProductName, (r.Versions || []).join('; '), r.NormalizedSeverity,
      r.CvssScore ?? '', r.ComponentOrPackage, r.FixedVersion, r.PublishedDate,
      (r.IsKev || r.VendorExploited) ? 'YES' : 'NO', r.SourceUrl, r.Title
    ].map(csvCell).join(','));
    downloadFile(`cve-export-${new Date().toISOString().slice(0,10)}.csv`, [headers.join(','), ...rows].join('\n'), 'text/csv;charset=utf-8');
  }

  // Event Wiring
  document.getElementById('btnSyncAll').addEventListener('click', async () => {
    setTicker('Manual sync started across all official principal websites...');
    await fetch('/api/refresh');
  });

  document.getElementById('btnResetProduct').addEventListener('click', () => {
    state.product = 'all';
    state.version = 'all';
    state.page = 1;
    renderProductCards();
    applyFiltersAndRender();
  });

  document.getElementById('btnClearFilters').addEventListener('click', () => {
    state.product = 'all';
    state.version = 'all';
    state.category = 'all';
    state.severity = 'all';
    state.kevOnly = false;
    state.search = '';
    state.page = 1;
    els.filterCategory.value = 'all';
    els.filterSeverity.value = 'all';
    els.filterKev.checked = false;
    els.searchInput.value = '';
    renderProductCards();
    applyFiltersAndRender();
  });

  els.refreshInterval.addEventListener('change', async () => {
    const sec = els.refreshInterval.value;
    await fetch('/api/refresh?interval=' + encodeURIComponent(sec));
    setTicker(sec === '0' ? 'Auto-sync disabled (manual mode)' : `Auto-sync interval updated to ${sec}s`);
  });

  els.searchInput.addEventListener('input', () => {
    state.search = els.searchInput.value;
    state.page = 1;
    applyFiltersAndRender();
  });
  els.filterCategory.addEventListener('change', () => {
    state.category = els.filterCategory.value;
    state.page = 1;
    applyFiltersAndRender();
  });
  els.filterSeverity.addEventListener('change', () => {
    state.severity = els.filterSeverity.value;
    state.page = 1;
    applyFiltersAndRender();
  });
  els.sortSelect.addEventListener('change', () => {
    state.sortBy = els.sortSelect.value;
    state.page = 1;
    applyFiltersAndRender();
  });
  els.filterKev.addEventListener('change', () => {
    state.kevOnly = els.filterKev.checked;
    state.page = 1;
    applyFiltersAndRender();
  });

  els.btnPrevPage.addEventListener('click', () => { if (state.page > 1) { state.page--; renderTable(); } });
  els.btnNextPage.addEventListener('click', () => { state.page++; renderTable(); });
  document.getElementById('btnCloseDrawer').addEventListener('click', closeDrawer);
  els.drawerBackdrop.addEventListener('click', closeDrawer);
  document.getElementById('btnExportCsv').addEventListener('click', exportCsv);
  document.getElementById('btnExportJson').addEventListener('click', () => {
    downloadFile(`cve-export-${new Date().toISOString().slice(0,10)}.json`, JSON.stringify(state.filteredItems, null, 2), 'application/json');
  });

  fetchInitialData();
  connectSse();
})();
