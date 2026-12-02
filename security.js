/**
 * IDEAgent Security page - supply-chain table.
 * Renders assets/security_summary.json (built by the "Update Docker Scout
 * Security Report" workflow) into the "What's inside the containers" table.
 */
(function () {
  'use strict';

  var SITE_ROOT = new URL('./', document.currentScript.src);
  var SUMMARY_URL = new URL('assets/security_summary.json', SITE_ROOT);
  var SEVERITIES = [
    { key: 'critical', label: 'C' },
    { key: 'high', label: 'H' },
    { key: 'medium', label: 'M' },
    { key: 'low', label: 'L' }
  ];
  var DATE_FORMAT = { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function formatDate(iso) {
    return new Date(iso).toLocaleDateString('en-US', DATE_FORMAT);
  }

  function shortDigest(digest) {
    return digest.replace(/^sha256:/, '').slice(0, 12);
  }

  function versionCell(image) {
    var td = el('td');
    td.appendChild(el('code', null, image.tag));
    if (image.digest) {
      td.appendChild(document.createElement('br'));
      td.appendChild(el('span', 'scout-meta', 'digest: ' + shortDigest(image.digest)));
    }
    if (image.created) {
      td.appendChild(document.createElement('br'));
      td.appendChild(el('span', 'scout-meta', 'built: ' + formatDate(image.created)));
    }
    return td;
  }

  function countsCell(image) {
    var td = el('td');
    SEVERITIES.forEach(function (sev, i) {
      if (i > 0) td.appendChild(document.createTextNode(' / '));
      var count = image.counts[sev.key];
      var cls = count > 0 ? 'scout-sev scout-sev-' + sev.key : 'scout-sev scout-sev-none';
      td.appendChild(el('span', cls, count + sev.label));
    });
    if (image.counts.unspecified > 0) {
      td.appendChild(document.createElement('br'));
      td.appendChild(el('span', 'scout-meta', '+' + image.counts.unspecified + ' unspecified'));
    }
    return td;
  }

  function cveItem(cve) {
    var li = el('li');
    li.appendChild(el('span', 'scout-badge scout-sev-' + cve.severity, cve.severity));
    li.appendChild(document.createTextNode(' '));
    var link = el('a', null, cve.id);
    link.href = cve.url || 'https://scout.docker.com/v/' + encodeURIComponent(cve.id);
    link.target = '_blank';
    link.rel = 'noopener';
    li.appendChild(link);
    if (cve.score !== null) li.appendChild(el('span', 'scout-meta', ' CVSS ' + cve.score));
    li.appendChild(document.createElement('br'));
    li.appendChild(el('span', 'scout-meta', cve.packages.join(', ')));
    li.appendChild(document.createElement('br'));
    li.appendChild(el('span', cve.fixed ? 'scout-fixed' : 'scout-meta',
      cve.fixed ? 'Fixed in ' + cve.fixed : 'No fix available yet'));
    return li;
  }

  function cvesCell(image) {
    var td = el('td');
    var total = image.cves.length;
    if (total === 0) {
      td.textContent = 'No vulnerable packages detected';
      return td;
    }
    var details = el('details', 'scout-details');
    details.appendChild(el('summary', null, total + ' CVEs · ' + image.fixable + ' with a fix'));
    var list = el('ul', 'scout-cve-list');
    image.cves.forEach(function (cve) { list.appendChild(cveItem(cve)); });
    details.appendChild(list);
    td.appendChild(details);
    return td;
  }

  function dependenciesCell(image) {
    var td = el('td');
    if (image.packages !== null) td.appendChild(document.createTextNode(image.packages + ' packages'));
    td.appendChild(document.createElement('br'));
    var link = el('a', null, 'Scout report (SARIF)');
    link.href = new URL(image.report, SITE_ROOT).href;
    td.appendChild(link);
    return td;
  }

  function imageRow(image, scannedOn) {
    var tr = el('tr');
    tr.appendChild(el('td', null, image.name));
    tr.appendChild(versionCell(image));
    tr.appendChild(countsCell(image));
    tr.appendChild(el('td', null, scannedOn));
    tr.appendChild(cvesCell(image));
    tr.appendChild(dependenciesCell(image));
    return tr;
  }

  function render(tbody, summary) {
    var scannedOn = formatDate(summary.generated_at);
    tbody.textContent = '';
    summary.images.forEach(function (image) { tbody.appendChild(imageRow(image, scannedOn)); });
  }

  function showError(tbody) {
    var cell = tbody.querySelector('td');
    if (cell) cell.textContent = 'The latest Docker Scout results could not be loaded. Please try again later.';
  }

  var tbody = document.getElementById('scout-table-body');
  if (!tbody) return;

  fetch(SUMMARY_URL, { cache: 'no-cache' })
    .then(function (response) {
      if (!response.ok) throw new Error('HTTP ' + response.status);
      return response.json();
    })
    .then(function (summary) { render(tbody, summary); })
    .catch(function (error) {
      console.error('security_summary.json:', error);
      showError(tbody);
    });
})();
