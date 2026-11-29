(function () {
  'use strict';

  var PRODUCT_DEFS = [
    { key: 'rhel', name: 'Red Hat Enterprise Linux', group: 'os', versions: ['RHEL 7', 'RHEL 8', 'RHEL 9', 'RHEL 10'], host: '://redhat.com' },
    { key: 'windows-server', name: 'Windows Server', group: 'os', versions: ['2016', '2019', '2022', '2025'], host: '://microsoft.com' },
    { key: 'solaris', name: 'Oracle Solaris 11.4', group: 'os', versions: ['Solaris 11.4'], host: '://oracle.com' },
    { key: 'oracle-linux', name: 'Oracle Linux', group: 'os', versions: ['OL 8', 'OL 9'], host: '://oracle.com' },
    { key: 'oracle-db', name: 'Oracle Database', group: 'db', versions: ['19c', '21c', '23ai'], host: '://oracle.com' },
    { key: 'weblogic', name: 'Oracle WebLogic Server', group: 'db', versions: ['12.2.1.4', '14.1.1', '14.1.2', '15.1.1'], host: '://oracle.com' },
    { key: 'postgresql', name: 'PostgreSQL', group: 'db', versions: ['PG 15', 'PG 16', 'PG 17', 'PG 18'], host: 'postgresql.org/support/security' },
    { key: 'java-jdk', name: 'Java / JDK', group: 'db', versions: ['11', '17', '21', '25', 'OpenJDK'], host: 'Oracle Java SE & Red Hat OpenJDK' }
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

  function q(selector) {
    return document.querySelector(selector);
  }

  function qa(selector) {
    return Array.from(document.querySelectorAll(selector));
  }

  function esc(val) {
    return String(val == null ? '' : val)
      .split('&').join('&amp;')
      .split('<').join('&lt;')
      .split('>').join('&gt;')
      .split('"').join('&quot;');
  }

  function mapProductKey(k) {
    if (k === 'oracle-solaris') return 'solaris';
    return k || 'other';
  }

  function mapCategory(item) {
    var cat = String(item.Category || '').toLowerCase();
    var pk = mapProductKey(item.ProductKey);
    if (cat.indexOf('os') !== -1 || cat.indexOf('operating') !== -1 || pk === 'rhel' || pk === 'windows-server' || pk === 'solaris' || pk === 'oracle-linux') {
      return 'os';
    }
    if (cat.indexOf('data') !== -1 || pk === 'oracle-db' || pk === 'postgresql') {
      return 'database';
    }
    if (cat.indexOf('mid') !== -1 || pk === 'weblogic') {
      return 'middleware';
    }
    if (cat.indexOf('run') !== -1 || cat.indexOf('java') !== -1 || pk === 'java-jdk') {
      return 'runtime';
    }
    return 'other';
  }

  function findContainers() {
    var grids = qa('.product-grid, .products-grid, .stack-grid, .cards-grid');
    var osContainer = q('#osProductGrid, #osGrid, #osCards') || grids.at(0) || null;
    var dbContainer = q('#dbProductGrid, #dbGrid, #dbCards') || grids.at(1) || null;

    if (!osContainer || !dbContainer) {
      var headings = qa('h2, h3, h4, .section-label, .group-title');
      for (var i = 0; i < headings.length; i++) {
        var txt = headings.at(i).textContent.trim().toLowerCase();
        if (!osContainer && txt === 'operating systems' && headings.at(i).nextElementSibling) {
          osContainer = headings.at(i).nextElementSibling;
        }
        if (!dbContainer && txt.indexOf('databases, middleware') !== -1 && headings.at(i).nextElementSibling) {
          dbContainer = headings.at(i).nextElementSibling;
        }
      }
    }

    var sourceContainer = q('#sourceBar, #sourcesBar, #sourcesStrip, .sources-list, .source-pills');
    if (!sourceContainer) {
      var h2s = qa('h2, h3');
      for (var j = 0; j < h2s.length; j++) {
        if (h2s.at(j).textContent.trim().toLowerCase().indexOf('official principal sources') !== -1) {
          var parent = h2s.at(j).parentElement;
          if (parent) {
            sourceContainer = parent.querySelector('div:last-child') || parent;
          }
        }
      }
    }

    return {
      osContainer: osContainer,
      dbContainer: dbContainer,
      sourceContainer: sourceContainer
    };
  }

  function setTicker(msg) {
    var el = q('#liveTicker, #feedTicker, .ticker-text, .feed-status');
    if (el) {
      el.textContent = msg;
      return;
    }
    var spans = qa('span, div');
    for (var i = 0; i < spans.length; i++) {
      var t = spans.at(i).textContent.trim();
      if (t.indexOf('Waiting for feed events') !== -1 || t.indexOf('Live refresh completed') !== -1 || t.indexOf('Error loading data') !== -1 || t.indexOf('Syncing live feeds') !== -1) {
        spans.at(i).textContent = msg;
        break;
      }
    }
  }

  function setLiveBadge(isOk, labelText) {
    var badge = q('#sseLabel, .live-label, .stream-status');
    var dot = q('#sseStatus, .live-dot, .status-dot');
    if (dot) {
      if (isOk) dot.classList.remove('disconnected');
      else dot.classList.add('disconnected');
    }
    if (badge) {
      badge.textContent = labelText;
      return;
    }
    var candidates = qa('span, div, button');
    for (var i = 0; i < candidates.length; i++) {
      var txt = candidates.at(i).textContent.trim();
      if (txt === 'Connecting live stream...' || txt === 'Reconnecting...' || txt === 'Live Sync Active' || txt === 'Sync Error') {
        candidates.at(i).textContent = labelText;
        break;
      }
    }
  }

  function renderSources() {
    var c = findContainers();
    if (!c.sourceContainer || !state.sources.length) return;

    var pillsHtml = state.sources.map(function (s) {
      var ok = s.Status === 'ok';
      var dotColor = ok ? '#22c55e' : '#ef4444';
      return '<a href="' + esc(s.VendorUrl || '#') + '" target="_blank" rel="noopener" ' +
        'style="display:inline-flex;align-items:center;gap:6px;padding:4px 10px;margin:3px;border-radius:6px;background:rgba(30,41,59,0.85);border:1px solid rgba(148,163,184,0.2);color:#e2e8f0;font-size:12px;text-decoration:none;">' +
        '<span style="width:7px;height:7px;border-radius:50%;background:' + dotColor + ';display:inline-block;"></span>' +
        '<span>' + esc(s.Name) + '</span>' +
        '<strong style="color:#38bdf8;">' + (ok ? (s.RecordCount || 0) : 'ERR') + '</strong>' +
        '</a>';
    }).join('');

    var existing = q('#dynamicSourcePills');
    if (existing) {
      existing.innerHTML = pillsHtml;
    } else {
      var wrap = document.createElement('div');
      wrap.id = 'dynamicSourcePills';
      wrap.style.cssText = 'display:flex;flex-wrap:wrap;gap:4px;margin-top:8px;';
      wrap.innerHTML = pillsHtml;
      c.sourceContainer.appendChild(wrap);
    }
  }

  function renderProductCards() {
    var c = findContainers();
    if (!c.osContainer || !c.dbContainer) return;

    var counts = {};
    for (var i = 0; i < state.allItems.length; i++) {
      var pk = mapProductKey(state.allItems.at(i).ProductKey);
      counts[pk] = (counts[pk] || 0) + 1;
    }

    function buildCard(p) {
      var isSelected = state.selectedProduct === p.key;
      var cnt = counts[p.key] || 0;
      var borderStyle = isSelected
        ? 'border:1px solid #38bdf8;background:rgba(14,165,233,0.14);'
        : 'border:1px solid rgba(148,163,184,0.16);background:rgba(15,23,42,0.75);';
      var chips = p.versions.map(function (v) {
        return '<span style="font-size:10px;padding:2px 6px;border-radius:4px;background:rgba(51,65,85,0.7);color:#cbd5e1;">' + esc(v) + '</span>';
      }).join('');

      return '<div class="product-card" data-product="' + esc(p.key) + '" style="cursor:pointer;padding:12px;border-radius:8px;' + borderStyle + '">' +
        '<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;">' +
          '<div>' +
            '<div style="font-weight:600;font-size:13px;color:#f8fafc;">' + esc(p.name) + '</div>' +
            '<div style="font-size:11px;color:#94a3b8;margin-top:2px;">' + esc(p.host) + '</div>' +
          '</div>' +
          '<span style="min-width:26px;text-align:center;padding:2px 8px;border-radius:999px;font-weight:700;font-size:12px;background:' + (cnt > 0 ? '#0284c7' : 'rgba(51,65,85,0.6)') + ';color:#fff;">' + cnt + '</span>' +
        '</div>' +
        '<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:10px;">' + chips + '</div>' +
      '</div>';
    }

    c.osContainer.style.display = 'grid';
    c.osContainer.style.gridTemplateColumns = 'repeat(auto-fit, minmax(210px, 1fr))';
    c.osContainer.style.gap = '10px';
    c.osContainer.innerHTML = PRODUCT_DEFS.filter(function (p) { return p.group === 'os'; }).map(buildCard).join('');

    c.dbContainer.style.display = 'grid';
    c.dbContainer.style.gridTemplateColumns = 'repeat(auto-fit, minmax(210px, 1fr))';
    c.dbContainer.style.gap = '10px';
    c.dbContainer.innerHTML = PRODUCT_DEFS.filter(function (p) { return p.group === 'db'; }).map(buildCard).join('');

    var cards = qa('.product-card[data-product]');
    for (var idx = 0; idx < cards.length; idx++) {
      cards.at(idx).addEventListener('click', function () {
        var key = this.getAttribute('data-product');
        state.selectedProduct = (state.selectedProduct === key) ? 'all' : key;
        state.page = 1;
        renderProductCards();
        applyFiltersAndRender();
      });
    }
  }

  function updateKpis(list) {
    var crit = 0;
    var high = 0;
    var med = 0;
    var low = 0;
    var unk = 0;
    var exp = 0;

    for (var i = 0; i < list.length; i++) {
      var it = list.at(i);
      var s = it.NormalizedSeverity || 'Unknown';
      if (s === 'Critical') crit++;
      else if (s === 'High') high++;
      else if (s === 'Medium') med++;
      else if (s === 'Low') low++;
      else unk++;
      if (it.IsKev || it.VendorExploited) exp++;
    }

    var mapIds = {
      '#statTotal, #kpiMatching': list.length,
      '#statCritical, #kpiCritical': crit,
      '#statHigh, #kpiHigh': high,
'#statExploited, #kpiExploited': exp
};
Object.keys(mapIds).forEach(function (sel) {
var el = q(sel);
if (el) el.textContent = mapIds[sel];
});
// Fallback berdasarkan label teks KPI
var kpiLabels = qa('div, span, p');
for (var k = 0; k < kpiLabels.length; k++) {
var label = kpiLabels.at(k).textContent.trim();
var targetNumEl = kpiLabels.at(k).nextElementSibling;
if (!targetNumEl) continue;
if (label === 'Matching CVEs') targetNumEl.textContent = list.length;
else if (label === 'Critical') targetNumEl.textContent = crit;
else if (label === 'High / Important') targetNumEl.textContent = high;
else if (label === 'Actively Exploited') targetNumEl.textContent = exp;
}
var distHeader = qa('div, span, h3').find(function (el) {
return el.textContent.trim().indexOf('Severity Distribution') !== -1;
});
if (distHeader && distHeader.parentElement) {
var legend = q('#customSevLegend');
if (!legend) {
legend = document.createElement('div');
legend.id = 'customSevLegend';
legend.style.cssText = 'display:flex;flex-wrap:wrap;gap:12px;font-size:12px;color:#cbd5e1;margin-top:10px;';
distHeader.parentElement.appendChild(legend);
}
legend.innerHTML =
'● Critical: ' + crit + '' +
'● High: ' + high + '' +
'● Medium: ' + med + '' +
'● Low: ' + low + '' +
'● Unknown: ' + unk + '';
}
}
function sevRank(s) {
if (s === 'Critical') return 4;
if (s === 'High') return 3;
if (s === 'Medium') return 2;
if (s === 'Low') return 1;
return 0;
}
function applyFiltersAndRender() {
var term = state.search.toLowerCase().trim();
var filtered = state.allItems.filter(function (item) {
var pk = mapProductKey(item.ProductKey);
if (state.selectedProduct !== 'all' && pk !== state.selectedProduct) return false;
if (state.category !== 'all' && mapCategory(item) !== state.category) return false;
if (state.severity !== 'all' && String(item.NormalizedSeverity || '').toLowerCase() !== state.severity) return false;
if (state.kevOnly && !(item.IsKev || item.VendorExploited)) return false;
if (term) {
var blob = [
item.CveId,
item.ProductName,
item.ComponentOrPackage,
item.FixedVersion,
item.Title,
item.Description
].join(' ').toLowerCase();
if (blob.indexOf(term) === -1) return false;
}
return true;
});
filtered.sort(function (a, b) {
if (state.sortBy === 'cvss') {
return (Number(b.CvssScore) || -1) - (Number(a.CvssScore) || -1);
}
if (state.sortBy === 'severity') {
return sevRank(b.NormalizedSeverity) - sevRank(a.NormalizedSeverity);
}
return String(b.PublishedDate || '').localeCompare(String(a.PublishedDate || ''));
});
state.filteredItems = filtered;
updateKpis(filtered);
renderTable();
}
function renderTable() {
var tbody = q('#cveTbody, #cveTableBody, table tbody');
if (!tbody) return;
var total = state.filteredItems.length;
var totalPages = Math.max(1, Math.ceil(total / state.pageSize));
if (state.page > totalPages) state.page = totalPages;
var start = (state.page - 1) * state.pageSize;
var rows = state.filteredItems.slice(start, start + state.pageSize);
var pageLabel = q('#paginationInfo, #pageInfo');
if (!pageLabel) {
pageLabel = qa('span, div').find(function (el) {
return el.textContent.trim().indexOf('Showing ') === 0 && el.textContent.indexOf('results') !== -1;
});
}
if (pageLabel) {
pageLabel.textContent = 'Showing ' + rows.length + ' of ' + total + ' results (Page ' + state.page + ' of ' + totalPages + ')';
}
if (!rows.length) {
tbody.innerHTML = 'No matching CVE records found.';
return;
}
tbody.innerHTML = rows.map(function (item, idx) {
var sev = item.NormalizedSeverity || 'Unknown';
var badgeBg = sev === 'Critical' ? '#dc2626' : (sev === 'High' ? '#ea580c' : (sev === 'Medium' ? '#ca8a04' : '#334155'));
var scoreStr = item.CvssScore != null ? (' · ' + Number(item.CvssScore).toFixed(1)) : '';
var kevHtml = (item.IsKev || item.VendorExploited)
? ' KEV'
: '';
var verHtml = (item.Versions || []).slice(0, 3).map(function (v) {
return '' + esc(v) + '';
}).join('');
return '' +
'' + esc(item.CveId) + '' + kevHtml + '' +
'' + esc(item.Severity || sev) + esc(scoreStr) + '' +
'' + esc(item.ProductName || item.ProductKey) + '' + verHtml + '' +
'' + esc(item.ComponentOrPackage || '-') + '' +
'' + esc(item.FixedVersion || '-') + '' +
'' + esc(item.PublishedDate || '-') + '' +
'' + esc(item.Title || item.Description || '-') + '' +
'';
}).join('');
}
async function fetchInitialData() {
try {
setTicker('Syncing live feeds from official vendor endpoints...');
var res = await fetch('/api/cves');
if (!res.ok) throw new Error('HTTP ' + res.status);
var data = await res.json();
if (data.fatalError) {
throw new Error(data.fatalError);
}
state.sources = Array.isArray(data.sources) ? data.sources : [];
state.stats = data.stats || {};
state.allItems = Array.isArray(data.items) ? data.items : [];
renderSources();
renderProductCards();
applyFiltersAndRender();
var now = new Date().toLocaleTimeString();
setLiveBadge(true, 'Live Sync Active');
setTicker('[' + now + '] Live refresh completed across ' + state.sources.length + ' principal vendor websites (' + state.allItems.length + ' CVEs)');
} catch (err) {
setLiveBadge(false, 'Sync Error');
setTicker('Error loading data: ' + err.message);
}
}
function setupAutoSync(seconds) {
if (autoSyncTimer) clearInterval(autoSyncTimer);
var sec = Number(seconds);
if (sec > 0) {
autoSyncTimer = setInterval(fetchInitialData, sec * 1000);
}
}
function downloadFile(filename, mime, content) {
var blob = new Blob([content], { type: mime });
var url = URL.createObjectURL(blob);
var a = document.createElement('a');
a.href = url;
a.download = filename;
a.click();
URL.revokeObjectURL(url);
}
function exportJson() {
downloadFile('cve-monitor-' + new Date().toISOString().slice(0, 10) + '.json', 'application/json', JSON.stringify(state.filteredItems, null, 2));
}
function exportCsv() {
var cols = ['CveId', 'ProductName', 'Severity', 'CvssScore', 'ComponentOrPackage', 'FixedVersion', 'PublishedDate', 'IsKev', 'Title', 'SourceUrl'];
var lines = [cols.join(',')];
for (var i = 0; i < state.filteredItems.length; i++) {
var item = state.filteredItems.at(i);
lines.push(cols.map(function (c) {
return '"' + String(item[c] == null ? '' : item[c]).split('"').join('""') + '"';
}).join(','));
}
downloadFile('cve-monitor-' + new Date().toISOString().slice(0, 10) + '.csv', 'text/csv;charset=utf-8;', lines.join('\n'));
}
function bindControls() {
// Search input
var searchInput = q('input[type="search"], input[placeholder*="Search CVE"]');
if (searchInput) {
searchInput.addEventListener('input', function () {
state.search = this.value;
state.page = 1;
applyFiltersAndRender();
});
}
// Dropdowns (Auto-Sync, Category, Severity, Sort)
var selects = qa('select');
for (var s = 0; s < selects.length; s++) {
(function (sel) {
var optText = Array.from(sel.options).map(function (o) { return o.text.toLowerCase(); }).join('|');
sel.addEventListener('change', function () {
var v = this.value.toLowerCase();
if (optText.indexOf('5 min') !== -1 || optText.indexOf('manual') !== -1) {
setupAutoSync(this.value);
} else if (optText.indexOf('all categories') !== -1) {
if (v.indexOf('operat') !== -1 || v === 'os') state.category = 'os';
else if (v.indexOf('data') !== -1) state.category = 'database';
else if (v.indexOf('mid') !== -1) state.category = 'middleware';
else if (v.indexOf('run') !== -1 || v.indexOf('java') !== -1) state.category = 'runtime';
else state.category = 'all';
state.page = 1;
applyFiltersAndRender();
} else if (optText.indexOf('all severities') !== -1) {
if (v.indexOf('crit') !== -1) state.severity = 'critical';
else if (v.indexOf('high') !== -1 || v.indexOf('imp') !== -1) state.severity = 'high';
else if (v.indexOf('med') !== -1 || v.indexOf('mod') !== -1) state.severity = 'medium';
else if (v.indexOf('low') !== -1) state.severity = 'low';
else state.severity = 'all';
state.page = 1;
applyFiltersAndRender();
} else if (optText.indexOf('newest') !== -1) {
if (v.indexOf('cvss') !== -1) state.sortBy = 'cvss';
else if (v.indexOf('sev') !== -1) state.sortBy = 'severity';
else state.sortBy = 'newest';
applyFiltersAndRender();
}
});
})(selects.at(s));
}
// KEV checkbox
var kevCb = q('input[type="checkbox"]');
if (kevCb) {
kevCb.addEventListener('change', function () {
state.kevOnly = this.checked;
state.page = 1;
applyFiltersAndRender();
});
}
// Buttons (Sync All Feeds, Export CSV, Export JSON, Show All Products, Clear Filters, Previous, Next)
var buttons = qa('button, a');
for (var b = 0; b < buttons.length; b++) {
(function (btn) {
var label = btn.textContent.trim().toLowerCase();
if (label === 'sync all feeds') {
btn.addEventListener('click', fetchInitialData);
} else if (label === 'export csv') {
btn.addEventListener('click', exportCsv);
} else if (label === 'export json') {
btn.addEventListener('click', exportJson);
} else if (label === 'show all products') {
btn.addEventListener('click', function () {
state.selectedProduct = 'all';
state.page = 1;
renderProductCards();
applyFiltersAndRender();
});
} else if (label === 'clear filters') {
btn.addEventListener('click', function () {
state.selectedProduct = 'all';
state.search = '';
state.category = 'all';
state.severity = 'all';
state.kevOnly = false;
state.page = 1;
if (searchInput) searchInput.value = '';
if (kevCb) kevCb.checked = false;
qa('select').forEach(function (el) {
if (el.options.length > 0 && el.options.at(0).text.toLowerCase().indexOf('all') === 0) {
el.selectedIndex = 0;
}
});
renderProductCards();
applyFiltersAndRender();
});
} else if (label === 'previous') {
btn.addEventListener('click', function () {
if (state.page > 1) {
state.page--;
renderTable();
}
});
} else if (label === 'next') {
btn.addEventListener('click', function () {
var maxP = Math.max(1, Math.ceil(state.filteredItems.length / state.pageSize));
if (state.page < maxP) {
state.page++;
renderTable();
}
});
}
})(buttons.at(b));
}
}
document.addEventListener('DOMContentLoaded', function () {
renderProductCards();
bindControls();
fetchInitialData();
setupAutoSync(300);
});
})();
