// ui.js
// Week 6: UI rendering, sidebar, pipeline, message display

const UI = {

  // ── PIPELINE INDICATOR ────────────────────────────────────
  setPipeline(stage) {
    const stages = ['query', 'detect', 'classify', 'fix'];
    const idx = stages.indexOf(stage);
    stages.forEach((s, i) => {
      const el = document.getElementById('pipe-' + s);
      if (el) el.className = 'pipe-step ' + (i <= idx ? 'active' : 'inactive');
    });
  },

  // ── ESCAPE HTML ──────────────────────────────────────────
  esc(str) {
    return str.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  },

  // ── FORMAT AI RESPONSE ───────────────────────────────────
  formatResponse(text) {
    // Code blocks
    text = text.replace(/```[\w]*\n?([\s\S]*?)```/g, '<div class="code-block">$1</div>');
    // Bold
    text = text.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
    // Line breaks (outside code blocks)
    text = text.replace(/\n/g, '<br>');
    return text;
  },

  // ── APPEND USER MESSAGE ──────────────────────────────────
  appendUserMsg(text) {
    const div = document.createElement('div');
    div.className = 'msg-row user';
    div.innerHTML = `
      <div class="msg-avatar avatar-user">👤</div>
      <div class="msg-bubble">
        <pre style="white-space:pre-wrap;font-size:12px;font-family:'JetBrains Mono',monospace;color:var(--text-secondary)">${this.esc(text)}</pre>
      </div>`;
    document.getElementById('messages').appendChild(div);
    this.scrollBottom();
  },

  // ── APPEND TYPING INDICATOR ──────────────────────────────
  appendTyping() {
    const div = document.createElement('div');
    div.className = 'msg-row'; div.id = 'typing-row';
    div.innerHTML = `
      <div class="msg-avatar avatar-ai">AI</div>
      <div class="msg-bubble">
        <div class="typing-indicator">
          <div class="typing-dot"></div>
          <div class="typing-dot"></div>
          <div class="typing-dot"></div>
        </div>
      </div>`;
    document.getElementById('messages').appendChild(div);
    this.scrollBottom();
  },

  removeTyping() {
    const t = document.getElementById('typing-row');
    if (t) t.remove();
  },

  // ── APPEND AI RESPONSE ───────────────────────────────────
  appendAIMsg(text, classification) {
    const div = document.createElement('div');
    div.className = 'msg-row';

    const badgeHtml = classification
      ? `<span class="classification-badge" style="background:${classification.bg};color:${classification.color};border:1px solid ${classification.border}">${classification.label}</span>
         ${classification.cwe ? `<span class="cwe-ref">${classification.cwe}</span>` : ''}
         <br><br>`
      : '';

    div.innerHTML = `
      <div class="msg-avatar avatar-ai">AI</div>
      <div class="msg-bubble">
        ${badgeHtml}
        <div class="response-text">${this.formatResponse(text)}</div>
      </div>`;
    document.getElementById('messages').appendChild(div);
    this.scrollBottom();
  },

  // ── WELCOME MESSAGE ──────────────────────────────────────
  renderWelcome() {
    const m = document.getElementById('messages');
    const div = document.createElement('div');
    div.className = 'msg-row';
    div.innerHTML = `
      <div class="msg-avatar avatar-ai">AI</div>
      <div class="msg-bubble">
        <div class="welcome-title">👋 Welcome to <em>SecureDebug AI!</em></div>
        <div class="welcome-sub">I detect, classify, and fix compiler errors in <strong>C, Java, and Python</strong>.</div>
        <div class="error-type-chips">
          <span class="chip chip-syntax">📝 Syntax Errors</span>
          <span class="chip chip-semantic">🔍 Semantic Errors</span>
          <span class="chip chip-security">🛡️ Security Risks</span>
        </div>
        <div class="welcome-hint">👉 <span>Click a scenario on the left to get started!</span></div>
      </div>`;
    m.appendChild(div);
  },

  // ── SIDEBAR ──────────────────────────────────────────────
  renderSidebar() {
    const list = document.getElementById('scenarioList');
    list.innerHTML = '';
    SAMPLE_SCENARIOS.forEach((s, i) => {
      const lc = s.language === 'Java' ? 'java' : s.language === 'Python' ? 'py' : 'c';
      const cc = s.category.toLowerCase();
      const div = document.createElement('div');
      div.className = 'scenario-item' + (i === 0 ? ' active' : '');
      div.innerHTML = `
        <div class="scenario-icon icon-${lc}">${s.icon}</div>
        <div class="scenario-info">
          <div class="scenario-name">${s.name}</div>
          <div class="scenario-tags">
            <span class="tag tag-${lc}">${s.language}</span>
            <span class="tag tag-${cc}">${s.category}</span>
          </div>
        </div>`;
      div.onclick = () => {
        document.querySelectorAll('.scenario-item').forEach(el => el.classList.remove('active'));
        div.classList.add('active');
        const input = document.getElementById('userInput');
        input.value = s.errorMessage;
        autoResize(input);
      };
      list.appendChild(div);
    });
  },

  scrollBottom() {
    const m = document.getElementById('messages');
    m.scrollTop = m.scrollHeight;
  }
};

// ── INPUT HELPERS ─────────────────────────────────────────────
function autoResize(el) {
  el.style.height = 'auto';
  el.style.height = Math.min(el.scrollHeight, 120) + 'px';
}

function handleKey(e) {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage(); }
}

// ── INIT ─────────────────────────────────────────────────────
UI.renderSidebar();
UI.renderWelcome();
