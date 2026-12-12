'use strict';

(function () {
  const state = {
    user: null,
    csrfToken: '',
    products: [],
    category: 'ALL',
    search: '',
    sort: 'featured',
    cart: [],
    promoCode: '',
    selectedSizes: {},
    sse: null,
    unreadAlerts: 0
  };

  const DEMO_CREDENTIALS = {
    customer: { email: 'customer@adidas-secure.id', pass: 'Customer#Adidas2026!' },
    manager: { email: 'manager@adidas-secure.id', pass: 'Manager#Adidas2026!' },
    admin: { email: 'admin@adidas-secure.id', pass: 'Admin#Adidas2026!' }
  };

  const el = (id) => document.getElementById(id);

  function formatIdr(n) {
    return 'Rp ' + Number(n || 0).toLocaleString('id-ID');
  }

  function formatTime(ts) {
    if (!ts) return '-';
    return new Date(ts).toLocaleString('id-ID');
  }

  function showToast(msg, isError = false) {
    const t = el('toast');
    t.textContent = msg;
    t.style.borderLeftColor = isError ? '#dc2626' : '#b6ff00';
    t.classList.remove('hidden');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => t.classList.add('hidden'), 4000);
  }

  async function api(url, options = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, options.headers || {});
    if (options.method && options.method !== 'GET' && state.csrfToken) {
      headers['X-CSRF-Token'] = state.csrfToken;
    }
    const res = await fetch(url, {
      credentials: 'same-origin',
      ...options,
      headers
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function productSvg(product) {
    const color = product.accent_color || '#111111';
    if (product.category === 'Accessories' || product.category === 'Training') {
      return `<svg viewBox="0 0 180 110" width="150" height="92" aria-hidden="true">
        <rect x="48" y="16" width="84" height="78" rx="14" fill="${color}" />
        <rect x="64" y="8" width="52" height="14" rx="7" fill="none" stroke="${color}" stroke-width="5" />
        <line x1="76" y1="30" x2="76" y2="82" stroke="#ffffff" stroke-width="5" />
        <line x1="90" y1="30" x2="90" y2="82" stroke="#ffffff" stroke-width="5" />
        <line x1="104" y1="30" x2="104" y2="82" stroke="#ffffff" stroke-width="5" />
      </svg>`;
    }
    return `<svg viewBox="0 0 220 115" width="175" height="92" aria-hidden="true">
      <path d="M26 76 C30 48, 52 34, 78 36 L106 52 L176 62 C194 65, 202 76, 198 86 L24 86 Z" fill="${color}" />
      <path d="M22 86 L200 86 C200 94, 192 98, 178 98 L26 98 C20 98, 20 90, 22 86 Z" fill="#ffffff" stroke="#18181b" stroke-width="2" />
      <line x1="92" y1="48" x2="82" y2="82" stroke="#b6ff00" stroke-width="5" stroke-linecap="round" />
      <line x1="106" y1="51" x2="96" y2="82" stroke="#b6ff00" stroke-width="5" stroke-linecap="round" />
      <line x1="120" y1="54" x2="110" y2="82" stroke="#b6ff00" stroke-width="5" stroke-linecap="round" />
    </svg>`;
  }

  async function loadHealth() {
    try {
      const h = await api('/api/health');
      el('healthStatusText').textContent = `Backup Valid: ${h.validBackups} | Alert Terbuka: ${h.openAlerts}`;
    } catch {
      el('healthStatusText').textContent = 'Sistem aktif';
    }
  }

  async function refreshSession() {
    try {
      const me = await api('/api/auth/me');
      if (me.authenticated && me.user) {
        state.user = me.user;
        state.csrfToken = me.csrfToken;
        state.unreadAlerts = me.unreadAlerts || 0;
        el('shipNameInput').value = me.user.name || '';
        el('shipPhoneInput').value = me.user.phone || '';
        el('shipAddressInput').value = me.user.address || '';
      } else {
        state.user = null;
        state.csrfToken = '';
        state.unreadAlerts = 0;
      }
    } catch {
      state.user = null;
      state.csrfToken = '';
    }
    renderAuthHeader();
    syncSseConnection();
  }

  function isPrivileged() {
    return state.user && (state.user.role === 'admin' || state.user.role === 'manager');
  }

  function renderAuthHeader() {
    const userPill = el('userPill');
    const openAuthBtn = el('openAuthBtn');
    const securityNavBtn = el('securityNavBtn');
    const navBadge = el('navAlertBadge');

    if (state.user) {
      userPill.classList.remove('hidden');
      openAuthBtn.classList.add('hidden');
      el('userNameText').textContent = state.user.name;
      el('userRoleChip').textContent = state.user.role.toUpperCase();
    } else {
      userPill.classList.add('hidden');
      openAuthBtn.classList.remove('hidden');
    }

    if (isPrivileged()) {
      securityNavBtn.classList.remove('hidden');
      if (state.unreadAlerts > 0) {
        navBadge.textContent = String(state.unreadAlerts);
        navBadge.classList.remove('hidden');
      } else {
        navBadge.classList.add('hidden');
      }
    } else {
      securityNavBtn.classList.add('hidden');
      if (!el('securityView').classList.contains('hidden')) {
        switchView('store');
      }
    }
  }

  function syncSseConnection() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    if (!isPrivileged()) return;

    const sse = new EventSource('/api/alerts/stream');
    state.sse = sse;

    sse.addEventListener('connected', () => {
      el('sseStatusBadge').textContent = `SSE Live (${state.user.role.toUpperCase()})`;
    });

    sse.addEventListener('security_alert', (ev) => {
      try {
        const payload = JSON.parse(ev.data);
        const alert = payload.alert;
        state.unreadAlerts += 1;
        renderAuthHeader();
        showLiveAlertBanner(alert);
        loadHealth();
        if (!el('securityView').classList.contains('hidden')) {
          loadSecurityCenter();
        }
      } catch {
        // ignore parse error
      }
    });

    sse.addEventListener('alert_updated', () => {
      if (!el('securityView').classList.contains('hidden')) {
        loadSecurityCenter();
      }
      loadHealth();
    });

    sse.onerror = () => {
      el('sseStatusBadge').textContent = 'SSE Reconnecting...';
    };
  }

  function showLiveAlertBanner(alert) {
    el('liveAlertTitle').textContent = `${alert.alert_code} — ${alert.title}`;
    el('liveAlertDesc').textContent = alert.description;
    el('liveAlertBanner').classList.remove('hidden');
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.view === viewName);
    });
    el('storeView').classList.toggle('hidden', viewName !== 'store');
    el('ordersView').classList.toggle('hidden', viewName !== 'orders');
    el('securityView').classList.toggle('hidden', viewName !== 'security');

    if (viewName === 'orders') loadOrders();
    if (viewName === 'security') loadSecurityCenter();
  }

  async function loadProducts() {
    const params = new URLSearchParams();
    if (state.category !== 'ALL') params.set('category', state.category);
    if (state.search) params.set('q', state.search);
    if (state.sort) params.set('sort', state.sort);

    const data = await api(`/api/products?${params.toString()}`);
    state.products = data.products || [];
    renderProducts();
  }

  function renderProducts() {
    const grid = el('productGrid');
    grid.replaceChildren();
    if (state.products.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted';
      empty.textContent = 'Produk tidak ditemukan.';
      grid.appendChild(empty);
      return;
    }

    for (const p of state.products) {
      const selectedSize = state.selectedSizes[p.id] || p.sizes[0];
      state.selectedSizes[p.id] = selectedSize;

      const card = document.createElement('article');
      card.className = 'product-card';

      const visual = document.createElement('div');
      visual.className = 'product-visual';
      if (p.image_url) {
        const img = document.createElement('img');
        img.className = 'product-img';
        img.src = p.image_url;
        img.alt = p.name;
        img.loading = 'lazy';
        visual.appendChild(img);
      } else {
        visual.innerHTML = productSvg(p);
      }

      const badge = document.createElement('span');
      badge.className = 'product-badge';
      badge.textContent = p.badge;
      visual.appendChild(badge);

      const stock = document.createElement('span');
      stock.className = 'product-stock';
      stock.textContent = `Stok: ${p.stock}`;
      visual.appendChild(stock);

      const body = document.createElement('div');
      body.className = 'product-body';

      const cat = document.createElement('div');
      cat.className = 'product-cat';
      cat.textContent = `${p.category} • ${p.sku}`;

      const title = document.createElement('h3');
      title.className = 'product-title';
      title.textContent = p.name;

      const color = document.createElement('div');
      color.className = 'product-color';
      color.textContent = p.colorway;

      const desc = document.createElement('p');
      desc.className = 'product-desc';
      desc.textContent = p.description;

      const sizeRow = document.createElement('div');
      sizeRow.className = 'size-row';
      for (const sz of p.sizes) {
        const sbtn = document.createElement('button');
        sbtn.type = 'button';
        sbtn.className = `size-btn${sz === selectedSize ? ' selected' : ''}`;
        sbtn.textContent = sz;
        sbtn.addEventListener('click', () => {
          state.selectedSizes[p.id] = sz;
          renderProducts();
        });
        sizeRow.appendChild(sbtn);
      }

      const price = document.createElement('div');
      price.className = 'product-price';
      price.textContent = formatIdr(p.price_idr);

      const addBtn = document.createElement('button');
      addBtn.type = 'button';
      addBtn.className = 'btn-volt full-w';
      addBtn.textContent = p.stock > 0 ? 'Tambah ke Keranjang' : 'Stok Habis';
      addBtn.disabled = p.stock <= 0;
      addBtn.addEventListener('click', () => addToCart(p, state.selectedSizes[p.id]));

      body.append(cat, title, color, desc, sizeRow, price, addBtn);
      card.append(visual, body);
      grid.appendChild(card);
    }
  }

  function addToCart(product, size) {
    const existing = state.cart.find((c) => c.productId === product.id && c.size === size);
    if (existing) {
      if (existing.qty >= product.stock) {
        showToast('Mencapai batas stok tersedia', true);
        return;
      }
      existing.qty += 1;
    } else {
      state.cart.push({
        productId: product.id,
        name: product.name,
        priceIdr: product.price_idr,
        size,
        qty: 1
      });
    }
    renderCart();
    showToast(`${product.name} (${size}) masuk keranjang`);
  }

  function renderCart() {
    const totalCount = state.cart.reduce((s, item) => s + item.qty, 0);
    el('cartCountBadge').textContent = String(totalCount);

    const container = el('cartItemsContainer');
    container.replaceChildren();
    if (state.cart.length === 0) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = 'Keranjang belanja masih kosong.';
      container.appendChild(p);
    } else {
      state.cart.forEach((item, idx) => {
        const row = document.createElement('div');
        row.className = 'cart-row';

        const left = document.createElement('div');
        const t = document.createElement('strong');
        t.textContent = item.name;
        const sub = document.createElement('div');
        sub.className = 'muted';
        sub.textContent = `Ukuran ${item.size} • ${formatIdr(item.priceIdr)} x ${item.qty}`;
        left.append(t, sub);

        const right = document.createElement('div');
        right.style.display = 'flex';
        right.style.gap = '6px';
        const minus = document.createElement('button');
        minus.className = 'btn-outline-sm';
        minus.textContent = '-';
        minus.addEventListener('click', () => {
          item.qty -= 1;
          if (item.qty <= 0) state.cart.splice(idx, 1);
          renderCart();
        });
        const plus = document.createElement('button');
        plus.className = 'btn-outline-sm';
        plus.textContent = '+';
        plus.addEventListener('click', () => {
          item.qty += 1;
          renderCart();
        });
        right.append(minus, plus);

        row.append(left, right);
        container.appendChild(row);
      });
    }

    const subtotal = state.cart.reduce((s, i) => s + i.priceIdr * i.qty, 0);
    const discount = state.promoCode === 'ADIDAS10' ? Math.round(subtotal * 0.1) : 0;
    const total = Math.max(0, subtotal - discount);

    el('cartSubtotalText').textContent = formatIdr(subtotal);
    el('cartDiscountText').textContent = formatIdr(discount);
    el('cartTotalText').textContent = formatIdr(total);
  }

  async function loadOrders() {
    const container = el('ordersList');
    container.replaceChildren();
    if (!state.user) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = 'Silakan masuk terlebih dahulu untuk melihat pesanan.';
      container.appendChild(p);
      return;
    }

    try {
      const data = await api('/api/orders');
      if (!data.orders.length) {
        const p = document.createElement('p');
        p.className = 'muted';
        p.textContent = 'Belum ada pesanan.';
        container.appendChild(p);
        return;
      }
      for (const o of data.orders) {
        const card = document.createElement('div');
        card.className = 'order-card';

        const top = document.createElement('div');
        top.className = 'alert-top';
        const code = document.createElement('strong');
        code.textContent = `${o.orderCode} — ${formatIdr(o.totalIdr)}`;
        const badge = document.createElement('span');
        badge.className = `status-pill ${o.integrityValid ? 'VERIFIED' : 'TAMPERED'}`;
        badge.textContent = o.integrityValid ? 'HMAC VERIFIED' : 'INTEGRITY WARNING';
        top.append(code, badge);

        const meta = document.createElement('div');
        meta.className = 'muted';
        meta.textContent = `${formatTime(o.createdAt)} | Pembeli: ${o.customerName} | Bayar: ${o.paymentMethod} (*${o.paymentLast4})`;

        const ship = document.createElement('div');
        ship.className = 'mono';
        ship.textContent = `Pengiriman: ${o.shippingName} | ${o.shippingPhone} | ${o.shippingAddress}`;

        const items = document.createElement('div');
        items.style.marginTop = '6px';
        items.style.fontSize = '13px';
        items.textContent = o.items.map((i) => `${i.name} (${i.size}) x${i.qty}`).join(', ');

        card.append(top, meta, ship, items);
        container.appendChild(card);
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function loadSecurityCenter() {
    if (!isPrivileged()) return;
    try {
      const filterStatus = el('alertFilterStatus').value;
      const [overview, alertsData, backupsData] = await Promise.all([
        api('/api/security/overview'),
        api(`/api/alerts${filterStatus ? `?status=${encodeURIComponent(filterStatus)}` : ''}`),
        api('/api/backups')
      ]);

      renderKpis(overview.posture);
      renderAlerts(alertsData.alerts || []);
      renderBackups(backupsData.backups || []);
      renderBlockedIps(overview.blockedIps || []);
      renderAuditLogs(overview.recentAudits || []);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderKpis(p) {
    const kpiGrid = el('securityKpis');
    kpiGrid.replaceChildren();
    const cards = [
      { label: 'Enkripsi Data At-Rest', val: `${p.encryptedPiiUsers}/${p.totalUsers} User`, sub: p.encryptionAtRest },
      { label: 'Alert Anomali Terbuka', val: String(p.openAlerts), sub: `${p.criticalAlerts} Critical belum selesai` },
      { label: 'Sesi Aktif & Terikat', val: String(p.activeSessions), sub: p.transportGuards },
      { label: 'Backup Terenkripsi Terakhir', val: p.lastBackup ? p.lastBackup.status : 'NONE', sub: p.lastBackup ? p.lastBackup.filename : '-' }
    ];
    for (const c of cards) {
      const box = document.createElement('div');
      box.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = c.label;
      const v = document.createElement('div');
      v.className = 'kpi-val';
      v.textContent = c.val;
      const s = document.createElement('div');
      s.className = 'kpi-sub';
      s.textContent = c.sub;
      box.append(l, v, s);
      kpiGrid.appendChild(box);
    }
  }

  function renderAlerts(alerts) {
    const list = el('alertsList');
    list.replaceChildren();
    if (!alerts.length) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = 'Tidak ada alert anomali pada filter ini.';
      list.appendChild(p);
      return;
    }

    for (const a of alerts) {
      const item = document.createElement('div');
      item.className = `alert-item ${a.severity} ${a.status}`;

      const top = document.createElement('div');
      top.className = 'alert-top';
      const left = document.createElement('div');
      left.style.display = 'flex';
      left.style.gap = '6px';
      left.style.alignItems = 'center';

      const sev = document.createElement('span');
      sev.className = `sev-pill ${a.severity}`;
      sev.textContent = a.severity;

      const code = document.createElement('strong');
      code.textContent = `${a.alert_code} • ${a.category}`;
      left.append(sev, code);

      const st = document.createElement('span');
      st.className = `status-pill ${a.status}`;
      st.textContent = a.status;
      top.append(left, st);

      const title = document.createElement('div');
      title.style.fontWeight = '700';
      title.textContent = a.title;

      const desc = document.createElement('div');
      desc.style.fontSize = '12.5px';
      desc.textContent = a.description;

      const meta = document.createElement('div');
      meta.className = 'mono';
      meta.textContent = `IP: ${a.source_ip} | Target: ${a.target_path || '-'} | ${formatTime(a.created_at)}`;

      const delWrap = document.createElement('div');
      delWrap.className = 'delivery-tags';
      const grouped = new Map();
      for (const d of a.deliveries || []) {
        const key = `${d.recipient_role.toUpperCase()}: ${d.recipient_email}`;
        if (!grouped.has(key)) grouped.set(key, []);
        grouped.get(key).push(d.channel);
      }
      for (const [label, channels] of grouped.entries()) {
        const tag = document.createElement('span');
        tag.className = 'delivery-tag';
        tag.textContent = `Terkirim ke ${label} (${channels.join('+')})`;
        delWrap.appendChild(tag);
      }

      const actions = document.createElement('div');
      actions.className = 'alert-actions';
      if (a.status === 'OPEN') {
        const ackBtn = document.createElement('button');
        ackBtn.className = 'btn-outline-sm';
        ackBtn.textContent = 'Acknowledge';
        ackBtn.addEventListener('click', () => updateAlert(a.id, 'ACKNOWLEDGED'));
        actions.appendChild(ackBtn);
      }
      if (a.status !== 'RESOLVED') {
        const resBtn = document.createElement('button');
        resBtn.className = 'btn-volt-sm';
        resBtn.textContent = 'Resolve';
        resBtn.addEventListener('click', () => updateAlert(a.id, 'RESOLVED'));
        actions.appendChild(resBtn);
      }
      if (a.source_ip && a.source_ip !== '127.0.0.1') {
        const blkBtn = document.createElement('button');
        blkBtn.className = 'btn-danger-sm';
        blkBtn.textContent = `Blokir ${a.source_ip}`;
        blkBtn.addEventListener('click', () => blockIp(a.source_ip, `Dari alert ${a.alert_code}`));
        actions.appendChild(blkBtn);
      }

      item.append(top, title, desc, meta, delWrap, actions);
      list.appendChild(item);
    }
  }

  function renderBackups(backups) {
    const list = el('backupsList');
    list.replaceChildren();
    if (!backups.length) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = 'Belum ada backup.';
      list.appendChild(p);
      return;
    }

    for (const b of backups) {
      const box = document.createElement('div');
      box.className = 'backup-item';

      const top = document.createElement('div');
      top.className = 'alert-top';
      const name = document.createElement('strong');
      name.textContent = b.filename;
      const st = document.createElement('span');
      st.className = `status-pill ${b.status}`;
      st.textContent = b.status;
      top.append(name, st);

      const info = document.createElement('div');
      info.className = 'muted';
      info.textContent = `${b.encryption_algo} | ${(b.size_bytes / 1024).toFixed(1)} KB | Trigger: ${b.trigger_type} | ${formatTime(b.created_at)}`;

      const hash = document.createElement('div');
      hash.className = 'mono';
      hash.textContent = `SHA-256: ${b.sha256_checksum}`;

      const actions = document.createElement('div');
      actions.className = 'backup-actions';

      const verBtn = document.createElement('button');
      verBtn.className = 'btn-outline-sm';
      verBtn.textContent = 'Verifikasi AES & SHA-256';
      verBtn.addEventListener('click', () => verifyBackup(b.id));
      actions.appendChild(verBtn);

      if (state.user && state.user.role === 'admin') {
        const restBtn = document.createElement('button');
        restBtn.className = 'btn-danger-sm';
        restBtn.textContent = 'Restore DB';
        restBtn.addEventListener('click', () => restoreBackup(b.id, b.filename));
        actions.appendChild(restBtn);
      } else {
        const note = document.createElement('span');
        note.className = 'muted';
        note.textContent = '(Restore khusus role Admin)';
        actions.appendChild(note);
      }

      box.append(top, info, hash, actions);
      list.appendChild(box);
    }
  }

  function renderBlockedIps(ips) {
    const list = el('blockedIpsList');
    list.replaceChildren();
    if (!ips.length) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = 'Tidak ada IP yang sedang diblokir.';
      list.appendChild(p);
      return;
    }

    for (const row of ips) {
      const box = document.createElement('div');
      box.className = 'compact-row';
      const top = document.createElement('div');
      top.className = 'alert-top';
      const ipTxt = document.createElement('strong');
      ipTxt.textContent = row.ip_address;
      const unblk = document.createElement('button');
      unblk.className = 'btn-outline-sm';
      unblk.textContent = 'Buka Blokir';
      unblk.addEventListener('click', () => unblockIp(row.ip_address));
      top.append(ipTxt, unblk);

      const reason = document.createElement('div');
      reason.className = 'muted';
      reason.textContent = `${row.reason} (Oleh: ${row.blocked_by})`;
      box.append(top, reason);
      list.appendChild(box);
    }
  }

  function renderAuditLogs(logs) {
    const list = el('auditLogsList');
    list.replaceChildren();
    for (const l of logs.slice(0, 15)) {
      const box = document.createElement('div');
      box.className = 'audit-row';
      const top = document.createElement('div');
      top.className = 'alert-top';
      const act = document.createElement('strong');
      act.textContent = `${l.action} (${l.outcome})`;
      const time = document.createElement('span');
      time.className = 'muted';
      time.textContent = formatTime(l.created_at);
      top.append(act, time);

      const detail = document.createElement('div');
      detail.className = 'mono';
      detail.textContent = `Role: ${l.actor_role || '-'} | Resource: ${l.resource} | IP: ${l.ip_address}`;
      box.append(top, detail);
      list.appendChild(box);
    }
  }

  async function updateAlert(id, status) {
    try {
      await api(`/api/alerts/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) });
      state.unreadAlerts = Math.max(0, state.unreadAlerts - 1);
      renderAuthHeader();
      await loadSecurityCenter();
      await loadHealth();
      showToast(`Alert diperbarui ke ${status}`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function blockIp(ipAddress, reason) {
    try {
      await api('/api/security/block-ip', {
        method: 'POST',
        body: JSON.stringify({ ipAddress, reason })
      });
      await loadSecurityCenter();
      showToast(`IP ${ipAddress} diblokir`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function unblockIp(ipAddress) {
    try {
      await api('/api/security/unblock-ip', {
        method: 'POST',
        body: JSON.stringify({ ipAddress })
      });
      await loadSecurityCenter();
      showToast(`Blokir IP ${ipAddress} dibuka`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function verifyBackup(id) {
    try {
      const res = await api(`/api/backups/${id}/verify`, { method: 'POST', body: '{}' });
      await loadSecurityCenter();
      showToast(res.valid ? 'Backup VALID & lolos verifikasi AES-256-GCM + SHA-256' : `PERINGATAN: ${res.reason}`, !res.valid);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function restoreBackup(id, filename) {
    if (!window.confirm(`Pulihkan database ke snapshot ${filename}? Safety snapshot otomatis dibuat terlebih dahulu.`)) {
      return;
    }
    try {
      await api(`/api/backups/${id}/restore`, { method: 'POST', body: '{}' });
      await refreshSession();
      await loadProducts();
      await loadSecurityCenter();
      showToast(`Database berhasil dipulihkan dari ${filename}`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  // Event wiring
  function bindEvents() {
    el('brandHomeBtn').addEventListener('click', () => switchView('store'));

    document.querySelectorAll('.nav-tab').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });

    el('heroDemoSecurityBtn').addEventListener('click', () => {
      if (isPrivileged()) {
        switchView('security');
      } else {
        openAuthModal();
        showToast('Masuk sebagai Store Manager atau Security Admin di modal untuk membuka Security Center');
      }
    });

    el('jumpToAlertsBtn').addEventListener('click', () => {
      el('liveAlertBanner').classList.add('hidden');
      switchView('security');
    });
    el('dismissLiveAlertBtn').addEventListener('click', () => {
      el('liveAlertBanner').classList.add('hidden');
    });

    // Category, Search, Sort
    el('categoryPills').addEventListener('click', (e) => {
      const btn = e.target.closest('.pill');
      if (!btn) return;
      document.querySelectorAll('.pill').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      state.category = btn.dataset.cat;
      loadProducts();
    });

    el('searchInput').addEventListener('input', (e) => {
      state.search = e.target.value;
      loadProducts();
    });

    el('sortSelect').addEventListener('change', (e) => {
      state.sort = e.target.value;
      loadProducts();
    });

    // Cart Drawer
    const toggleCart = (open) => {
      el('cartDrawer').classList.toggle('hidden', !open);
      el('cartDrawer').setAttribute('aria-hidden', open ? 'false' : 'true');
    };
    el('openCartBtn').addEventListener('click', () => toggleCart(true));
    el('closeCartBtn').addEventListener('click', () => toggleCart(false));
    el('cartBackdrop').addEventListener('click', () => toggleCart(false));

    el('applyPromoBtn').addEventListener('click', () => {
      state.promoCode = el('promoCodeInput').value.trim().toUpperCase();
      renderCart();
      showToast(state.promoCode === 'ADIDAS10' ? 'Kode promo ADIDAS10 (10%) diterapkan!' : 'Kode promo tidak dikenali', state.promoCode !== 'ADIDAS10');
    });

    el('checkoutForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!state.user) {
        toggleCart(false);
        openAuthModal();
        showToast('Silakan masuk terlebih dahulu untuk checkout', true);
        return;
      }
      if (!state.cart.length) {
        showToast('Keranjang belanja kosong', true);
        return;
      }
      try {
        const res = await api('/api/orders', {
          method: 'POST',
          body: JSON.stringify({
            items: state.cart.map((c) => ({ productId: c.productId, size: c.size, qty: c.qty })),
            shippingName: el('shipNameInput').value,
            shippingPhone: el('shipPhoneInput').value,
            shippingAddress: el('shipAddressInput').value,
            paymentMethod: el('payMethodSelect').value,
            paymentLast4: el('payLast4Input').value,
            promoCode: state.promoCode
          })
        });
        state.cart = [];
        state.promoCode = '';
        renderCart();
        toggleCart(false);
        await loadProducts();
        showToast(`Order ${res.order.orderCode} berhasil & terenkripsi!`);
        switchView('orders');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Auth Modal
    const openAuthModal = () => {
      el('authModal').classList.remove('hidden');
      el('authModal').setAttribute('aria-hidden', 'false');
    };
    const closeAuthModal = () => {
      el('authModal').classList.add('hidden');
      el('authModal').setAttribute('aria-hidden', 'true');
    };
    el('openAuthBtn').addEventListener('click', openAuthModal);
    el('closeAuthBtn').addEventListener('click', closeAuthModal);
    el('authBackdrop').addEventListener('click', closeAuthModal);

    document.querySelectorAll('.auth-tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('.auth-tab').forEach((t) => t.classList.remove('active'));
        tab.classList.add('active');
        const isLogin = tab.dataset.authtab === 'login';
        el('loginForm').classList.toggle('hidden', !isLogin);
        el('registerForm').classList.toggle('hidden', isLogin);
      });
    });

    el('loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      await performLogin(el('loginEmail').value, el('loginPassword').value);
    });

    document.querySelectorAll('.demo-login-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const cred = DEMO_CREDENTIALS[btn.dataset.role];
        if (!cred) return;
        await performLogin(cred.email, cred.pass);
      });
    });

    async function performLogin(email, password) {
      try {
        await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ email, password })
        });
        closeAuthModal();
        await refreshSession();
        await loadHealth();
        showToast(`Selamat datang, ${state.user.name}`);
        if (isPrivileged()) {
          switchView('security');
        }
      } catch (err) {
        showToast(err.message, true);
      }
    }

    el('registerForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const email = el('regEmail').value;
        const password = el('regPassword').value;
        await api('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({
            name: el('regName').value,
            email,
            password,
            phone: el('regPhone').value,
            address: el('regAddress').value
          })
        });
        await performLogin(email, password);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('logoutBtn').addEventListener('click', async () => {
      try {
        await api('/api/auth/logout', { method: 'POST', body: '{}' });
      } catch {
        // ignore
      }
      await refreshSession();
      switchView('store');
      showToast('Anda telah keluar dengan aman');
    });

    el('refreshOrdersBtn').addEventListener('click', loadOrders);
    el('refreshSecurityBtn').addEventListener('click', loadSecurityCenter);
    el('alertFilterStatus').addEventListener('change', loadSecurityCenter);

    el('createBackupBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/backups', {
          method: 'POST',
          body: JSON.stringify({ notes: `Manual backup oleh ${state.user.email}` })
        });
        await loadSecurityCenter();
        await loadHealth();
        showToast(`Backup terenkripsi dibuat: ${res.backup.filename}`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.querySelectorAll('[data-sim]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api('/api/alerts/simulate', {
            method: 'POST',
            body: JSON.stringify({ scenario: btn.dataset.sim })
          });
          await loadSecurityCenter();
          await loadHealth();
          showToast('Simulasi anomali dikirim ke Admin & Manager');
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });

    el('testRealSqliBtn').addEventListener('click', async () => {
      try {
        await api("/api/products?q=' OR 1=1 UNION SELECT password_hash FROM users --");
      } catch (err) {
        showToast(`WAF memblokir probe SQLi (${err.status}): ${err.message}`);
        await loadSecurityCenter();
        await loadHealth();
      }
    });

    el('manualBlockIpBtn').addEventListener('click', async () => {
      const ipVal = el('manualBlockIpInput').value.trim();
      if (!ipVal) return;
      await blockIp(ipVal, 'Blokir manual dari Security Center');
      el('manualBlockIpInput').value = '';
    });
  }

  async function init() {
    bindEvents();
    renderCart();
    await refreshSession();
    await loadProducts();
    await loadHealth();
  }

  init();
})();
