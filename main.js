/**
 * IDEAgent Documentation - Smart Navigation & Interactivity
 */
(function () {
  'use strict';

  /**
   * Site Navigation Configuration
   * Single source of truth for site-wide navigation.
   * Edit this list to easily add, hide, or remove pages.
   */
  var NAV_CONFIG = {
    // Mode: 'exclude' (Option A: omit current page, GSC-safe & cleanest mobile/desktop UX)
    //       'mark'    (Option B: show current page marked with '*' and aria-current)
    mode: 'exclude',
    items: [
      { id: 'index', label: 'Overview', href: '/' },
      { id: 'pricing', label: 'Pricing', href: '/pricing', highlight: true },
      { id: 'architecture', label: 'Architecture', href: '/architecture' },
      { id: 'setup', label: 'Setup Guide', href: '/setup', aliases: ['plugin', 'gateway_plugin_setup'] },
      { id: 'gateway', label: 'Gateway', href: '/gateway' },
      { id: 'mcp', label: 'MCP & RAG', href: '/mcp' },
      { id: 'server_config', label: 'Server Config', href: '/server_config' },
      { id: 'about', label: 'About', href: '/about' },
      { id: 'security', label: 'Security', href: '/security' },
      { id: 'github', label: 'GitHub ↗', href: 'https://github.com/ideagent', external: true, isButton: true }
    ]
  };

  /**
   * Site root URL, derived from this script's own location.
   * main.js lives in the site root, so the current page path is taken
   * relative to it, also from pages in a sub-folder (e.g. /videos/).
   * Nav hrefs are root-relative canonical URLs (e.g. '/setup').
   */
  var SITE_ROOT = new URL('./', document.currentScript.src);

  /**
   * Normalize a page path to its canonical key: lowercase, no leading or
   * trailing slash, no .html/.htm extension, and 'index' as ''.
   * '/setup', 'setup.html' and 'setup' all become 'setup'.
   */
  function normalizePagePath(path) {
    var key = path.toLowerCase().replace(/^\/+|\/+$/g, '').replace(/\.html?$/, '');
    return key === 'index' ? '' : key;
  }

  /**
   * Detect the current page key relative to the site root,
   * e.g. 'setup' or 'videos/setup' ('' for the overview).
   */
  function getCurrentPagePath() {
    var rootPath = SITE_ROOT.pathname.toLowerCase();
    var path = window.location.pathname.toLowerCase();
    var relPath = path.indexOf(rootPath) === 0 ? path.slice(rootPath.length) : path;
    return normalizePagePath(relPath);
  }

  /**
   * Build and render the smart navigation bar
   */
  function renderSmartNav() {
    var nav = document.getElementById('main-nav');
    if (!nav) return;

    var currentPath = getCurrentPagePath();
    var mode = nav.getAttribute('data-nav-mode') || NAV_CONFIG.mode || 'exclude';
    var frag = document.createDocumentFragment();

    NAV_CONFIG.items.forEach(function (item) {
      if (item.hidden) return;

      var isCurrent = false;
      if (!item.external) {
        var itemFile = normalizePagePath((item.href || '').split('#')[0]);
        if (item.aliases && item.aliases.indexOf(currentPath) !== -1) {
          isCurrent = true;
        } else if (itemFile === currentPath) {
          isCurrent = true;
        }
      }

      // Option A: Exclude current page
      if (isCurrent && mode === 'exclude') {
        return;
      }

      var el;
      if (isCurrent && mode === 'mark') {
        // Option B: Mark current page with *
        el = document.createElement('span');
        el.className = 'nav-current';
        el.setAttribute('aria-current', 'page');
        el.textContent = '* ' + item.label;
        if (item.highlight) {
          el.classList.add('nav-highlight');
        }
      } else {
        el = document.createElement('a');
        el.href = item.external ? item.href : new URL(item.href, SITE_ROOT).href;
        el.textContent = item.label;
        if (item.external) {
          el.target = '_blank';
          el.rel = 'noopener';
        }
        if (item.isButton) {
          el.className = 'btn btn-ghost';
        } else if (item.highlight) {
          el.className = 'nav-highlight';
        }
      }

      frag.appendChild(el);
    });

    nav.innerHTML = '';
    nav.appendChild(frag);
  }

  // Render smart navigation
  renderSmartNav();

  // Mobile menu toggle & interactions
  var toggle = document.querySelector('.nav-toggle');
  var nav = document.getElementById('main-nav');

  if (toggle && nav) {
    var setMenuState = function (isOpen) {
      toggle.setAttribute('aria-expanded', String(isOpen));
      toggle.setAttribute('aria-label', isOpen ? 'Close navigation' : 'Open navigation');
      nav.classList.toggle('is-open', isOpen);
      document.body.classList.toggle('nav-open', isOpen);
    };

    toggle.addEventListener('click', function () {
      var isCurrentlyOpen = toggle.getAttribute('aria-expanded') === 'true';
      setMenuState(!isCurrentlyOpen);
    });

    // Close when clicking any navigation link (event delegation)
    nav.addEventListener('click', function (e) {
      if (e.target && e.target.tagName.toLowerCase() === 'a') {
        setMenuState(false);
      }
    });

    // Close on outside click
    document.addEventListener('click', function (e) {
      if (nav.classList.contains('is-open') && !nav.contains(e.target) && !toggle.contains(e.target)) {
        setMenuState(false);
      }
    });

    // Close on Escape key
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && nav.classList.contains('is-open')) {
        setMenuState(false);
        toggle.focus();
      }
    });
  }

  // WebMCP Integration (Lighthouse Agentic Browsing & Chrome Model Context API)
  var registerWebMCPTools = function () {
    var mc = (typeof document !== 'undefined' && document.modelContext) ||
             (typeof navigator !== 'undefined' && navigator.modelContext);

    if (!mc || typeof mc.registerTool !== 'function') {
      return;
    }

    // Tool 1: switch_showcase_tab (if showcase is present on the page)
    var showcaseDots = document.querySelectorAll('.showcase-dot');
    if (showcaseDots.length > 0) {
      try {
        mc.registerTool({
          name: 'switch_showcase_tab',
          description: 'Switch the active product screenshot showcase tab in the hero section to chat, threads, tasks, or edits view.',
          inputSchema: {
            type: 'object',
            properties: {
              tab: {
                type: 'string',
                enum: ['chat', 'threads', 'tasks', 'edits'],
                description: 'The target screenshot tab to activate.'
              }
            },
            required: ['tab']
          },
          execute: function (params) {
            var target = params && params.tab;
            var targetDot = document.querySelector('.showcase-dot[data-target="' + target + '"]');
            if (targetDot) {
              targetDot.click();
              return 'Activated showcase tab: ' + target;
            }
            return 'Tab not found: ' + target;
          }
        });
      } catch (err) {
        console.warn('WebMCP switch_showcase_tab registration error:', err);
      }
    }

    // Tool 2: get_documentation_directory
    try {
      mc.registerTool({
        name: 'get_documentation_directory',
        description: 'Returns the index of IDEAgent documentation pages, guides, and tool specifications.',
        inputSchema: {
          type: 'object',
          properties: {}
        },
        execute: function () {
          return JSON.stringify([
            { title: 'IDEAgent Home', url: 'https://ideagent.eu/', description: 'Product overview, privacy features, and download' },
            { title: 'Pricing & Plans', url: 'https://ideagent.eu/pricing', description: 'Plugin pricing, 30-day free trial, volume discounts, and complimentary licenses' },
            { title: 'Architecture', url: 'https://ideagent.eu/architecture', description: 'System design, plugin-gateway architecture, and security layers' },
            { title: 'Setup Guide', url: 'https://ideagent.eu/setup', description: 'Marketplace install, onboarding, Docker deployment, and plugin configuration' },
            { title: 'Gateway', url: 'https://ideagent.eu/gateway', description: 'Multi-agent gateway setup, remote hosts, and ACP daemon' },
            { title: 'MCP Tools Reference', url: 'https://ideagent.eu/mcp', description: 'Catalog of built-in Model Context Protocol tools' },
            { title: 'Server Configuration', url: 'https://ideagent.eu/server_config', description: 'Gateway config files, environment variables, and sandbox limits' },
            { title: 'IDE Integration', url: 'https://ideagent.eu/ide-integration', description: 'How the agent uses the PyCharm symbol index, inspections, refactorings, and test runner' },
            { title: 'Agent Cross-Project Coordination (ACP)', url: 'https://ideagent.eu/acp', description: 'Coordinating agents across dependent projects' },
            { title: 'Egress Secret Redaction', url: 'https://ideagent.eu/redaction', description: 'Optional gateway filter that redacts secrets before they reach the model' },
            { title: 'Security & Network Transparency', url: 'https://ideagent.eu/security', description: 'Captured outbound connections and public Docker Scout reports' },
            { title: 'About', url: 'https://ideagent.eu/about', description: 'The story behind IDEAgent' },
            { title: 'LLM Specification', url: 'https://ideagent.eu/llms.txt', description: 'Structured machine-readable site overview' }
          ], null, 2);
        }
      });
    } catch (err) {
      console.warn('WebMCP get_documentation_directory registration error:', err);
    }

    // Tool 3: get_page_toc
    try {
      mc.registerTool({
        name: 'get_page_toc',
        description: 'Extracts headings and major sections from the current document to provide a structured table of contents.',
        inputSchema: {
          type: 'object',
          properties: {}
        },
        execute: function () {
          var headings = Array.prototype.slice.call(document.querySelectorAll('h1, h2, h3'));
          var toc = headings.map(function (h) {
            return {
              level: h.tagName.toLowerCase(),
              title: h.textContent.trim(),
              id: h.id || null
            };
          });
          return JSON.stringify(toc, null, 2);
        }
      });
    } catch (err) {
      console.warn('WebMCP get_page_toc registration error:', err);
    }
  };

  // Run WebMCP registration after DOM is loaded
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', registerWebMCPTools);
  } else {
    registerWebMCPTools();
  }
})();
