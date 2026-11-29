(function () {
  'use strict';

  var PRODUCT_CATALOG = [
    { key: 'rhel', name: 'Red Hat Enterprise Linux', group: 'os', versions: ['RHEL 7', 'RHEL 8', 'RHEL 9', 'RHEL 10'], vendorHost: '://redhat.com' },
    { key: 'windows-server', name: 'Windows Server', group: 'os', versions: ['2016', '2019', '2022', '2025'], vendorHost: '://microsoft.com' },
    { key: 'oracle-solaris', name: 'Oracle Solaris 11.4', group: 'os', versions: ['Solaris 11.4'], vendorHost: '://oracle.com' },
    { key: 'oracle-linux', name: 'Oracle Linux', group: 'os', versions: ['OL 8', 'OL 9'], vendorHost: '://oracle.com' },
    { key: 'oracle-db', name: 'Oracle Database', group: 'db', versions: ['19c', '21c', '23ai'], vendorHost: '://oracle.com' },
    { key: 'weblogic', name: 'Oracle WebLogic Server', group: 'db', versions: ['12.2.1.4', '14.1.1', '14.1.2', '15.1.1'], vendorHost: '://oracle.com' },
    { key: 'postgresql', name: 'PostgreSQL', group: 'db', versions: ['PG 15', 'PG 16', 'PG 17', 'PG 18'], vendorHost: 'postgresql.org/support/security' },
    { key: 'java-jdk', name: 'Java / JDK', group: 'db', versions: ['11', '17', '21', '25', 'OpenJDK'], vendorHost: 'Oracle Java SE & Red Hat OpenJDK' }
  ];

  var state = {
    sources: [],
    stats: { total: 0, kevOrExploited: 0, byProduct: {}, bySeverity: {} },
    allItems: [],
    filteredItems: [],
    selectedProduct: 'all',
    search: '',
    category: 'all',
    severity: 'all',
    sortBy: 'newest',
    kevOnly: false,
    page: 1,
    pageSize: 25
  };

  var autoSyncTimer = null;

  function byId(id) {
    return document.getElementById(id);
  }

  function escHtml(str) {
    return String(str == null ? '' : str)
      .split('&').join('&amp;')
      .split('<').join('&lt;')
      .split('>').join('&gt;')
      .split('"').join('&quot;');
  }

  function setTicker(msg) {
    var el = byId('liveTicker');
    if (el) el.textContent = msg;
  }

  function normalizeProductKey(key) {
    if (key === 'solaris') return 'oracle-solaris';
    return key || 'other';
  }

  function renderSources() {
    var container = byId('sourcesStrip');
    if (!container) return;
    if (!state.sources.length) {
      container.innerHTML = '';
      return;
    }
    container.innerHTML = state.sources.map(function (s) {
      var isOk = s.Status === 'ok';
      return '<a class="source-pill ' + (isOk ? 'ok' : 'err') + '" href="' + escHtml(s.VendorUrl || '#') + '" target="_blank" rel="noopener">' +
        '<span class="dot"></span>' +
        '<span>' + escHtml(s.Name) + '</span>' +
        '<strong>' + (isOk ? (s.RecordCount || 0) : 'ERR') + '</strong>' +
        '</a>';
    }).join('');
  }

  function renderProductCards() {
    var osGrid = byId('osCards');
    var dbGrid = byId('dbCards');
    if (!osGrid || !dbGrid) return;

    var counts = {};
    for (var i = 0; i < state.allItems.length; i++) {
      var pk = normalizeProductKey(state.allItems.at(i).ProductKey);
      counts[pk] = (counts[pk] || 0) + 1;
    }

    function cardHtml(p) {
      var active = state.selectedProduct === p.key ? ' active' : '';
      var count = counts[p.key] || 0;
      var badges = p.versions.map(function (v) {
        return '<span class="ver-chip">' + escHtml(v) + '</span>';
      }).join('');
      return '<div class="product-card' + active + '" data-product="' + escHtml(p.key) + '">' +
        '<div class="product-card-top">' +
          '<div>' +
            '<div class="product-title">' + escHtml(p.name) + '</div>' +
            '<div class="product-host">' + escHtml(p.vendorHost) + '</div>' +
          '</div>' +
          '<span class="product-count">' + count + '</span>' +
        '</div>' +
        '<div class="product-versions">' + badges + '</div>' +
      '</div>';
    }

    osGrid.innerHTML = PRODUCT_CATALOG.filter(function (p) { return p.group === 'os'; }).map(cardHtml).join('');
    dbGrid.innerHTML = PRODUCT_CATALOG.filter(function (p) { return p.group === 'db'; }).map(cardHtml).join('');

    var cards = document.querySelectorAll('.product-card');
    for (var c = 0; c < cards.length; c++) {
      cards[c].addEventListener('click', function () {
        var key = this.getAttribute('data-product');
        state.selectedProduct = (state.selectedProduct === key) ? 'all' : key;
        state.page = 1;
        renderProductCards();
        applyFiltersAndRender();
      });
    }
  }

  function applyFiltersAndRender() {
    var q = state.search.toLowerCase().trim();
    var filtered = state.allItems.filter(function (item) {
      var pk = normalizeProductKey(item.ProductKey);
      if (state.selectedProduct !== 'all' && pk !== state.selectedProduct) return false;
      if (state.category !== 'all' && String(item.Category || '').toLowerCase() !== state.category.toLowerCase()) return false;
      if (state.severity !== 'all' && String(item.NormalizedSeverity || '').toLowerCase() !== state.severity.toLowerCase()) return false;
      if (state.kevOnly && !(item.IsKev || item.VendorExploited)) return false;
      if (q) {
        var hay = [
          item.CveId,
          item.ProductName,
          item.ComponentOrPackage,
          item.FixedVersion,
          item.Title,
          item.Description
        ].join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    filtered.sort(function (a, b) {
      if (state.sortBy === 'cvss') {
        return (Number(b.CvssScore) || -1) - (Number(a.CvssScore) || -1);
      }
      if (state.sortBy === 'oldest') {
        return String(a.PublishedDate || '').localeCompare(String(b.PublishedDate || ''));
      }
      return String(b.PublishedDate || '').localeCompare(String(a.PublishedDate || ''));
    });

    state.filteredItems = filtered;
    renderKpis(filtered);
    renderTable();
  }

  function renderKpis(list) {
    var crit = 0;
    var high = 0;
    var med = 0;
    var low = 0;
    var unk = 0;
    var exploited = 0;

    for (var i = 0; i < list.length; i++) {
      var it = list.at(i);
      var sev = it.NormalizedSeverity || 'Unknown';
      if (sev === 'Critical') crit++;
      else if (sev === 'High') high++;
      else if (sev === 'Medium') med++;
      else if (sev === 'Low') low++;
      else unk++;
      if (it.IsKev || it.VendorExploited) exploited++;
    }

    if (byId('kpiMatching')) byId('kpiMatching').textContent = list.length;
    if (byId('kpiCritical')) byId('kpiCritical').textContent = crit;
    if (byId('kpiHigh')) byId('kpiHigh').textContent = high;
    if (byId('kpiExploited')) byId('kpiExploited').textContent = exploited;

    var total = Math.max(1, list.length);
    if (byId('barCritical')) byId('barCritical').style.width = ((crit / total) * 100) + '%';
    if (byId('barHigh')) byId('barHigh').style.width = ((high / total) * 100) + '%';
    if (byId('barMedium')) byId('barMedium').style.width = ((med / total) * 100) + '%';
    if (byId('barLow')) byId('barLow').style.width = ((low / total) * 100) + '%';

    if (byId('sevLegend')) {
      byId('sevLegend').innerHTML =
        '<span>Critical: ' + crit + '</span>' +
        '<span>High: ' + high + '</span>' +
        '<span>Medium: ' + med + '</span>' +
        '<span>Low: ' + low + '</span>' +
        '<span>Unknown: ' + unk + '</span>';
    }
  }

  function renderTable() {
    var tbody = byId('cveTableBody');
    if (!tbody) return;

    var total = state.filteredItems.length;
    var maxPage = Math.max(1, Math.ceil(total / state.pageSize));
    if (state.page > maxPage) state.page = maxPage;

    var start = (state.page - 1) * state.pageSize;
    var slice = state.filteredItems.slice(start, start + state.pageSize);

    if (byId('pageInfo')) {
      byId('pageInfo').textContent = 'Showing ' + slice.length + ' of ' + total + ' results (Page ' + state.page + '/' + maxPage + ')';
    }

    if (!slice.length) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;padding:24px;">No matching CVEs found.</td></tr>';
      return;
    }

    tbody.innerHTML = slice.map(function (item) {
      var sev = item.NormalizedSeverity || 'Unknown';
      var sevCls = sev.toLowerCase();
      var scoreTxt = item.CvssScore != null ? (' · ' + Number(item.CvssScore).toFixed(1)) : '';
      var kevBadge = (item.IsKev || item.VendorExploited) ? ' <span class="kev-tag">KEV</span>' : '';
      var versHtml = (item.Versions || []).slice(0, 3).map(function (v) {
        return '<span class="ver-chip">' + escHtml(v) + '</span>';
      }).join('');

      return '<tr class="cve-row" data-cve="' + escHtml(item.CveId) + '">' +
        '<td><a href="' + escHtml(item.SourceUrl || '#') + '" target="_blank" rel="noopener">' + escHtml(item.CveId) + '</a>' + kevBadge + '</td>' +
        '<td><span class="sev-badge ' + escHtml(sevCls) + '">' + escHtml(item.Severity || sev) + escHtml(scoreTxt) + '</span></td>' +
        '<td><div>' + escHtml(item.ProductName || item.ProductKey) + '</div><div class="product-versions">' + versHtml + '</div></td>' +
        '<td>' + escHtml(item.ComponentOrPackage || '-') + '</td>' +
        '<td>' + escHtml(item.FixedVersion || '-') + '</td>' +
        '<td>' + escHtml(item.PublishedDate || '-') + '</td>' +
        '<td>' + escHtml(item.Title || item.Description || '-') + '</td>' +
      '</tr>';
    }).join('');
  }

  async function fetchInitialData() {
    var sseDot = byId('sseStatus');
    var sseLabel = byId('sseLabel');
    var updatedLabel = byId('lastUpdatedLabel');

    try {
      setTicker('Syncing live feeds from official vendor endpoints...');
      var res = await fetch('/api/cves');
      if (!res.ok) throw new Error('HTTP ' + res.status);
      var json = await res.json();

      if (json.fatalError) {
        throw new Error(json.fatalError);
      }

      state.sources = Array.isArray(json.sources) ? json.sources : [];
      state.stats = json.stats || {};
      state.allItems = Array.isArray(json.items) ? json.items : [];
renderSources();
renderProductCards();
applyFiltersAndRender();
if (sseDot) sseDot.classList.remove('disconnected');
if (sseLabel) sseLabel.textContent = 'Live Sync Active';
var nowStr = new Date().toLocaleTimeString();
if (updatedLabel) updatedLabel.textContent = 'Synced ' + nowStr;
setTicker('[' + nowStr + '] Live refresh completed (' + state.allItems.length + ' CVEs loaded)');
} catch (err) {
if (sseDot) sseDot.classList.add('disconnected');
if (sseLabel) sseLabel.textContent = 'Sync Error';
setTicker('Error loading data: ' + err.message);
}
}
function setupAutoSync() {
if (autoSyncTimer) clearInterval(autoSyncTimer);
var sel = byId('refreshInterval');
var sec = sel ? Number(sel.value) : 300;
if (sec > 0) {
autoSyncTimer = setInterval(fetchInitialData, sec * 1000);
}
}
function exportJson() {
var blob = new Blob([JSON.stringify(state.filteredItems, null, 2)], { type: 'application/json' });
var url = URL.createObjectURL(blob);
var a = document.createElement('a');
a.href = url;
a.download = 'cve-export-' + new Date().toISOString().slice(0, 10) + '.json';
a.click();
URL.revokeObjectURL(url);
}
function exportCsv() {
var headers = ['CveId', 'ProductName', 'Severity', 'CvssScore', 'ComponentOrPackage', 'FixedVersion', 'PublishedDate', 'IsKev', 'Title', 'SourceUrl'];
var lines = [headers.join(',')];
for (var i = 0; i < state.filteredItems.length; i++) {
var r = state.filteredItems.at(i);
var row = headers.map(function (h) {
var val = String(r[h] == null ? '' : r[h]).split('"').join('""');
return '"' + val + '"';
});
lines.push(row.join(','));
}
var blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
var url = URL.createObjectURL(blob);
var a = document.createElement('a');
a.href = url;
a.download = 'cve-export-' + new Date().toISOString().slice(0, 10) + '.csv';
a.click();
URL.revokeObjectURL(url);
}
function wireEvents() {
var searchEl = byId('searchInput');
if (searchEl) {
searchEl.addEventListener('input', function () {
state.search = this.value;
state.page = 1;
applyFiltersAndRender();
});
}
var catEl = byId('categoryFilter');
if (catEl) {
catEl.addEventListener('change', function () {
state.category = this.value;
state.page = 1;
applyFiltersAndRender();
});
}
var sevEl = byId('severityFilter');
if (sevEl) {
sevEl.addEventListener('change', function () {
state.severity = this.value;
state.page = 1;
applyFiltersAndRender();
});
}
var sortEl = byId('sortSelect');
if (sortEl) {
sortEl.addEventListener('change', function () {
state.sortBy = this.value;
applyFiltersAndRender();
});
}
var kevEl = byId('kevOnly');
if (kevEl) {
kevEl.addEventListener('change', function () {
state.kevOnly = this.checked;
state.page = 1;
applyFiltersAndRender();
});
}
var clearBtn = byId('btnClearFilters');
if (clearBtn) {
clearBtn.addEventListener('click', function () {
state.selectedProduct = 'all';
state.search = '';
state.category = 'all';
state.severity = 'all';
state.kevOnly = false;
state.page = 1;
if (searchEl) searchEl.value = '';
if (catEl) catEl.value = 'all';
if (sevEl) sevEl.value = 'all';
if (kevEl) kevEl.checked = false;
renderProductCards();
applyFiltersAndRender();
});
}
var showAllBtn = byId('btnShowAll');
if (showAllBtn) {
showAllBtn.addEventListener('click', function () {
state.selectedProduct = 'all';
state.page = 1;
renderProductCards();
applyFiltersAndRender();
});
}
var syncBtn = byId('btnSyncAll');
if (syncBtn) syncBtn.addEventListener('click', fetchInitialData);
var refreshSel = byId('refreshInterval');
if (refreshSel) refreshSel.addEventListener('change', setupAutoSync);
var csvBtn = byId('btnExportCsv');
if (csvBtn) csvBtn.addEventListener('click', exportCsv);
var jsonBtn = byId('btnExportJson');
if (jsonBtn) jsonBtn.addEventListener('click', exportJson);
var prevBtn = byId('btnPrev');
if (prevBtn) {
prevBtn.addEventListener('click', function () {
if (state.page > 1) {
state.page--;
renderTable();
}
});
}
var nextBtn = byId('btnNext');
if (nextBtn) {
nextBtn.addEventListener('click', function () {
var maxPage = Math.max(1, Math.ceil(state.filteredItems.length / state.pageSize));
if (state.page < maxPage) {
state.page++;
renderTable();
}
});
}
}
document.addEventListener('DOMContentLoaded', function () {
renderProductCards();
wireEvents();
fetchInitialData();
setupAutoSync();
});
})();
