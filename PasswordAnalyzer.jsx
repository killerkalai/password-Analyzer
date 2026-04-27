import { useState, useEffect, useRef, useCallback } from "react";

// ─── Common weak passwords list ───────────────────────────────────────────────
const COMMON_PASSWORDS = new Set([
  "password","password1","123456","123456789","12345678","qwerty","abc123",
  "111111","1234567","iloveyou","admin","letmein","welcome","monkey","dragon",
  "pass","master","hello","shadow","sunshine","princess","football","charlie",
  "donald","password123","qwerty123","iloveyou1","admin123","root","toor",
  "test","guest","user","login","123123","654321","666666","888888","12345",
  "1234","1111","0000","password!","p@ssword","p@ssw0rd","passw0rd",
]);

// ─── Strength evaluation engine ───────────────────────────────────────────────
function analyzePassword(pwd) {
  if (!pwd) return null;

  const len = pwd.length;
  const has = {
    lower:   /[a-z]/.test(pwd),
    upper:   /[A-Z]/.test(pwd),
    digit:   /[0-9]/.test(pwd),
    symbol:  /[^a-zA-Z0-9]/.test(pwd),
    space:   /\s/.test(pwd),
  };

  // Charset size for entropy
  let charsetSize = 0;
  if (has.lower)  charsetSize += 26;
  if (has.upper)  charsetSize += 26;
  if (has.digit)  charsetSize += 10;
  if (has.symbol) charsetSize += 32;
  if (has.space)  charsetSize += 1;

  const entropy = charsetSize > 0 ? Math.log2(Math.pow(charsetSize, len)) : 0;

  // Penalties
  const repeats     = /(.)\1{2,}/.test(pwd);
  const sequential  = /(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz|012|123|234|345|456|567|678|789|890)/i.test(pwd);
  const keyboard    = /(qwerty|asdf|zxcv|qazwsx|1qaz|2wsx)/i.test(pwd);
  const isCommon    = COMMON_PASSWORDS.has(pwd.toLowerCase());
  const allSameChar = new Set(pwd.split("")).size === 1;

  // Score (0–100)
  let score = 0;
  if (len >= 8)  score += 10;
  if (len >= 12) score += 15;
  if (len >= 16) score += 15;
  if (len >= 20) score += 10;
  if (has.lower)   score += 10;
  if (has.upper)   score += 10;
  if (has.digit)   score += 10;
  if (has.symbol)  score += 15;
  if (entropy > 40) score += 5;
  if (entropy > 60) score += 5;
  if (repeats)    score -= 10;
  if (sequential) score -= 10;
  if (keyboard)   score -= 10;
  if (isCommon)   score  = Math.min(score, 10);
  if (allSameChar) score = 5;
  score = Math.max(0, Math.min(100, score));

  // Crack time estimate (10B guesses/sec)
  const combinations = charsetSize > 0 ? Math.pow(charsetSize, len) : 1;
  const seconds = combinations / 10_000_000_000;
  const crackTime = formatCrackTime(seconds);

  // Criteria list
  const criteria = [
    { id: "len8",     label: "At least 8 characters",          pass: len >= 8 },
    { id: "len12",    label: "At least 12 characters",         pass: len >= 12 },
    { id: "lower",    label: "Lowercase letter (a–z)",         pass: has.lower },
    { id: "upper",    label: "Uppercase letter (A–Z)",         pass: has.upper },
    { id: "digit",    label: "Number (0–9)",                   pass: has.digit },
    { id: "symbol",   label: "Special character (!@#…)",       pass: has.symbol },
    { id: "noRepeat", label: "No repeated characters (aaa)",   pass: !repeats },
    { id: "noSeq",    label: "No sequential patterns (123)",   pass: !sequential },
    { id: "noKbd",    label: "No keyboard patterns (qwerty)",  pass: !keyboard },
    { id: "noCommon", label: "Not a commonly used password",   pass: !isCommon },
  ];

  const level =
    score >= 80 ? "Strong" :
    score >= 55 ? "Moderate" :
    score >= 30 ? "Weak" : "Very Weak";

  return { score, level, entropy, crackTime, criteria, has, isCommon, repeats, sequential, keyboard };
}

function formatCrackTime(seconds) {
  if (seconds < 1)          return "Instantly";
  if (seconds < 60)         return `${Math.round(seconds)}s`;
  if (seconds < 3600)       return `${Math.round(seconds/60)} min`;
  if (seconds < 86400)      return `${Math.round(seconds/3600)} hours`;
  if (seconds < 2592000)    return `${Math.round(seconds/86400)} days`;
  if (seconds < 31536000)   return `${Math.round(seconds/2592000)} months`;
  if (seconds < 1e9)        return `${Math.round(seconds/31536000)} years`;
  if (seconds < 1e12)       return "Centuries";
  return "Heat death of universe";
}

// ─── Password generator ───────────────────────────────────────────────────────
const CHARS = {
  lower:  "abcdefghijklmnopqrstuvwxyz",
  upper:  "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digit:  "0123456789",
  symbol: "!@#$%^&*()-_=+[]{}|;:,.<>?",
};

function generatePassword(length = 16) {
  const pool = CHARS.lower + CHARS.upper + CHARS.digit + CHARS.symbol;
  let pwd = "";
  // Guarantee at least one from each category
  ["lower","upper","digit","symbol"].forEach(k => {
    pwd += CHARS[k][Math.floor(Math.random() * CHARS[k].length)];
  });
  for (let i = pwd.length; i < length; i++) {
    pwd += pool[Math.floor(Math.random() * pool.length)];
  }
  // Shuffle
  return pwd.split("").sort(() => Math.random() - 0.5).join("");
}

// ─── Color helpers ─────────────────────────────────────────────────────────────
function levelColor(level) {
  return {
    "Very Weak": "#ff3b5c",
    "Weak":      "#ff8c42",
    "Moderate":  "#f5c518",
    "Strong":    "#00e676",
  }[level] || "#555";
}

// ─── Main Component ────────────────────────────────────────────────────────────
export default function PasswordAnalyzer() {
  const [password, setPassword] = useState("");
  const [show, setShow]         = useState(false);
  const [result, setResult]     = useState(null);
  const [suggestions, setSuggestions] = useState([]);
  const [history, setHistory]   = useState([]); // "database" of used passwords (hashed)
  const [copied, setCopied]     = useState(null);
  const [addedToHistory, setAddedToHistory] = useState(false);
  const inputRef = useRef(null);

  // Simple hash function (FNV-1a 32bit) for simulated DB
  const fakeHash = (str) => {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return h.toString(16).padStart(8, "0");
  };

  useEffect(() => {
    setResult(analyzePassword(password));
    setAddedToHistory(false);
  }, [password]);

  const handleGenerate = () => {
    const p = generatePassword(18);
    setPassword(p);
    setSuggestions([generatePassword(16), generatePassword(20), generatePassword(14)]);
  };

  const handleCopy = useCallback((text, id) => {
    navigator.clipboard.writeText(text).then(() => {
      setCopied(id);
      setTimeout(() => setCopied(null), 1800);
    });
  }, []);

  const handleAddToHistory = () => {
    const hash = fakeHash(password);
    if (!history.includes(hash)) {
      setHistory(prev => [hash, ...prev].slice(0, 10));
      setAddedToHistory(true);
    }
  };

  const isReused = password && history.includes(fakeHash(password));

  const color = result ? levelColor(result.level) : "#444";

  return (
    <div style={{
      minHeight: "100vh",
      background: "#0a0a0f",
      fontFamily: "'Courier New', monospace",
      color: "#c9d1d9",
      display: "flex",
      alignItems: "flex-start",
      justifyContent: "center",
      padding: "32px 16px",
    }}>
      {/* Scanline overlay */}
      <div style={{
        position: "fixed", inset: 0, pointerEvents: "none", zIndex: 0,
        backgroundImage: "repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,0,0,0.15) 2px, rgba(0,0,0,0.15) 4px)",
      }} />

      <div style={{ width: "100%", maxWidth: 680, position: "relative", zIndex: 1 }}>

        {/* Header */}
        <div style={{ marginBottom: 32, textAlign: "center" }}>
          <div style={{ fontSize: 11, letterSpacing: 6, color: "#00e676", marginBottom: 8, textTransform: "uppercase" }}>
            ◈ Security Analysis Tool ◈
          </div>
          <h1 style={{
            margin: 0, fontSize: "clamp(24px, 5vw, 38px)", fontWeight: 700,
            letterSpacing: -1, color: "#fff",
            textShadow: "0 0 40px rgba(0,230,118,0.25)",
          }}>
            Password Strength Analyzer
          </h1>
          <div style={{ marginTop: 8, fontSize: 12, color: "#555", letterSpacing: 1 }}>
            — CRYPTOGRAPHIC EVALUATION ENGINE v2.4 —
          </div>
        </div>

        {/* Input Panel */}
        <div style={{
          background: "#0d1117",
          border: `1px solid ${result ? color + "55" : "#21262d"}`,
          borderRadius: 12,
          padding: "24px",
          marginBottom: 20,
          transition: "border-color 0.4s",
          boxShadow: result ? `0 0 30px ${color}15` : "none",
        }}>
          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <div style={{ position: "relative", flex: 1 }}>
              <input
                ref={inputRef}
                type={show ? "text" : "password"}
                value={password}
                onChange={e => setPassword(e.target.value)}
                placeholder="Enter password to analyze..."
                style={{
                  width: "100%", boxSizing: "border-box",
                  background: "#010409",
                  border: "1px solid #21262d",
                  borderRadius: 8,
                  padding: "14px 48px 14px 16px",
                  fontSize: 15,
                  fontFamily: "'Courier New', monospace",
                  color: "#fff",
                  outline: "none",
                  letterSpacing: show ? 0 : 2,
                  transition: "border-color 0.3s",
                }}
                onFocus={e => e.target.style.borderColor = "#00e676"}
                onBlur={e => e.target.style.borderColor = "#21262d"}
              />
              {/* Show/hide */}
              <button
                onClick={() => setShow(s => !s)}
                style={{
                  position: "absolute", right: 12, top: "50%", transform: "translateY(-50%)",
                  background: "none", border: "none", cursor: "pointer",
                  color: "#555", fontSize: 16, padding: 4,
                  transition: "color 0.2s",
                }}
                onMouseEnter={e => e.target.style.color = "#00e676"}
                onMouseLeave={e => e.target.style.color = "#555"}
                title={show ? "Hide password" : "Show password"}
              >
                {show ? "🙈" : "👁"}
              </button>
            </div>

            {/* Copy current */}
            <button
              onClick={() => password && handleCopy(password, "main")}
              disabled={!password}
              style={{
                background: "#161b22", border: "1px solid #21262d",
                borderRadius: 8, padding: "14px 14px",
                color: copied === "main" ? "#00e676" : "#888",
                cursor: password ? "pointer" : "not-allowed",
                fontSize: 16, transition: "all 0.2s", flexShrink: 0,
              }}
              title="Copy password"
            >
              {copied === "main" ? "✓" : "⎘"}
            </button>
          </div>

          {/* Strength bar */}
          {result && (
            <div style={{ marginTop: 18 }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6, fontSize: 12 }}>
                <span style={{ color: "#555" }}>STRENGTH</span>
                <span style={{ color, fontWeight: 700, letterSpacing: 2 }}>{result.level.toUpperCase()}</span>
              </div>
              <div style={{ height: 6, background: "#161b22", borderRadius: 99, overflow: "hidden" }}>
                <div style={{
                  height: "100%", width: `${result.score}%`,
                  background: `linear-gradient(90deg, ${color}99, ${color})`,
                  borderRadius: 99,
                  transition: "width 0.5s cubic-bezier(0.4,0,0.2,1), background 0.4s",
                  boxShadow: `0 0 8px ${color}88`,
                }} />
              </div>
              <div style={{ display: "flex", gap: 20, marginTop: 12, flexWrap: "wrap" }}>
                <Stat label="SCORE"   value={`${result.score}/100`} color={color} />
                <Stat label="ENTROPY" value={`${Math.round(result.entropy)} bits`} color="#64b5f6" />
                <Stat label="CRACK TIME" value={result.crackTime} color="#ce93d8" />
                <Stat label="LENGTH"  value={`${password.length} chars`} color="#ffb74d" />
              </div>
            </div>
          )}

          {/* Reuse warning */}
          {isReused && (
            <div style={{
              marginTop: 14, padding: "10px 14px", borderRadius: 8,
              background: "#ff3b5c15", border: "1px solid #ff3b5c55",
              fontSize: 12, color: "#ff3b5c", letterSpacing: 0.5,
            }}>
              ⚠ PASSWORD REUSE DETECTED — This password exists in your history database.
            </div>
          )}
        </div>

        {/* Criteria + Actions row */}
        {result && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 20 }}>
            {/* Criteria */}
            <div style={{
              background: "#0d1117", border: "1px solid #21262d",
              borderRadius: 12, padding: "20px",
            }}>
              <div style={{ fontSize: 10, letterSpacing: 3, color: "#555", marginBottom: 14 }}>SECURITY CRITERIA</div>
              {result.criteria.map(c => (
                <div key={c.id} style={{
                  display: "flex", alignItems: "center", gap: 10,
                  marginBottom: 9, fontSize: 12,
                }}>
                  <span style={{
                    width: 18, height: 18, borderRadius: 4, flexShrink: 0,
                    background: c.pass ? "#00e67622" : "#ff3b5c22",
                    border: `1px solid ${c.pass ? "#00e676" : "#ff3b5c"}`,
                    display: "flex", alignItems: "center", justifyContent: "center",
                    fontSize: 10, color: c.pass ? "#00e676" : "#ff3b5c",
                    transition: "all 0.3s",
                  }}>
                    {c.pass ? "✓" : "✗"}
                  </span>
                  <span style={{ color: c.pass ? "#8b949e" : "#6e7681", lineHeight: 1.3 }}>{c.label}</span>
                </div>
              ))}
            </div>

            {/* Right column: actions + entropy viz */}
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              {/* Char types */}
              <div style={{
                background: "#0d1117", border: "1px solid #21262d",
                borderRadius: 12, padding: "16px",
              }}>
                <div style={{ fontSize: 10, letterSpacing: 3, color: "#555", marginBottom: 12 }}>CHARACTER TYPES</div>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                  {[
                    { label: "Lowercase", key: "lower", icon: "a" },
                    { label: "Uppercase", key: "upper", icon: "A" },
                    { label: "Numbers",   key: "digit", icon: "1" },
                    { label: "Symbols",   key: "symbol", icon: "#" },
                  ].map(({ label, key, icon }) => (
                    <div key={key} style={{
                      padding: "8px 10px", borderRadius: 6,
                      background: result.has[key] ? "#00e67608" : "#161b22",
                      border: `1px solid ${result.has[key] ? "#00e67644" : "#21262d"}`,
                      display: "flex", alignItems: "center", gap: 8,
                      transition: "all 0.3s",
                    }}>
                      <span style={{
                        fontWeight: 700, fontSize: 13,
                        color: result.has[key] ? "#00e676" : "#333",
                        fontFamily: "monospace",
                      }}>{icon}</span>
                      <span style={{ fontSize: 11, color: result.has[key] ? "#8b949e" : "#444" }}>{label}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Quick actions */}
              <div style={{
                background: "#0d1117", border: "1px solid #21262d",
                borderRadius: 12, padding: "16px", flex: 1,
              }}>
                <div style={{ fontSize: 10, letterSpacing: 3, color: "#555", marginBottom: 12 }}>ACTIONS</div>
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <ActionBtn onClick={handleAddToHistory} disabled={!password || addedToHistory || isReused}
                    color="#64b5f6">
                    {addedToHistory ? "✓ Saved to History" : "💾 Save to History DB"}
                  </ActionBtn>
                  <ActionBtn onClick={handleGenerate} color="#00e676">
                    ⚡ Generate Strong Password
                  </ActionBtn>
                </div>
                {history.length > 0 && (
                  <div style={{ marginTop: 14 }}>
                    <div style={{ fontSize: 10, color: "#555", marginBottom: 8, letterSpacing: 2 }}>STORED HASHES ({history.length})</div>
                    {history.map((h, i) => (
                      <div key={i} style={{
                        fontSize: 10, color: "#444", fontFamily: "monospace",
                        marginBottom: 3, letterSpacing: 1,
                      }}>
                        <span style={{ color: "#555" }}>[{String(i+1).padStart(2,"0")}]</span> {h}...
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Generated suggestions */}
        {suggestions.length > 0 && (
          <div style={{
            background: "#0d1117", border: "1px solid #00e67633",
            borderRadius: 12, padding: "20px", marginBottom: 20,
          }}>
            <div style={{ fontSize: 10, letterSpacing: 3, color: "#555", marginBottom: 14 }}>GENERATED ALTERNATIVES</div>
            {suggestions.map((s, i) => {
              const r = analyzePassword(s);
              return (
                <div key={i} style={{
                  display: "flex", alignItems: "center", gap: 12,
                  padding: "10px 14px", borderRadius: 8, marginBottom: 8,
                  background: "#010409", border: "1px solid #161b22",
                  transition: "border-color 0.2s",
                }}
                  onMouseEnter={e => e.currentTarget.style.borderColor = "#00e67644"}
                  onMouseLeave={e => e.currentTarget.style.borderColor = "#161b22"}
                >
                  <code style={{ flex: 1, fontSize: 13, color: "#00e676", letterSpacing: 1 }}>{s}</code>
                  <span style={{
                    fontSize: 10, color: levelColor(r.level),
                    letterSpacing: 1, flexShrink: 0,
                  }}>{r.level}</span>
                  <span style={{ fontSize: 10, color: "#555", flexShrink: 0 }}>{r.score}/100</span>
                  <button
                    onClick={() => { handleCopy(s, `sug-${i}`); setPassword(s); }}
                    style={{
                      background: "none", border: "1px solid #21262d",
                      borderRadius: 6, padding: "4px 10px",
                      color: copied === `sug-${i}` ? "#00e676" : "#555",
                      cursor: "pointer", fontSize: 11, flexShrink: 0,
                      transition: "all 0.2s",
                    }}
                  >
                    {copied === `sug-${i}` ? "✓" : "Use"}
                  </button>
                </div>
              );
            })}
          </div>
        )}

        {/* Empty state */}
        {!password && (
          <div style={{
            textAlign: "center", padding: "40px 20px",
            color: "#333", fontSize: 13, letterSpacing: 1,
          }}>
            <div style={{ fontSize: 40, marginBottom: 12, filter: "grayscale(1) opacity(0.3)" }}>🔐</div>
            <div>Type a password above to begin analysis</div>
            <div style={{ marginTop: 8, fontSize: 11 }}>or generate one with the button above</div>
          </div>
        )}

        {/* Footer */}
        <div style={{ textAlign: "center", fontSize: 10, color: "#333", marginTop: 16, letterSpacing: 1 }}>
          ANALYSIS PERFORMED LOCALLY — NO DATA IS TRANSMITTED
        </div>
      </div>
    </div>
  );
}

function Stat({ label, value, color }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
      <span style={{ fontSize: 9, letterSpacing: 2, color: "#555" }}>{label}</span>
      <span style={{ fontSize: 13, color, fontWeight: 700 }}>{value}</span>
    </div>
  );
}

function ActionBtn({ onClick, disabled, color, children }) {
  const [hovered, setHovered] = useState(false);
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        width: "100%",
        padding: "10px 12px",
        background: hovered && !disabled ? `${color}18` : "transparent",
        border: `1px solid ${disabled ? "#21262d" : hovered ? color : color + "55"}`,
        borderRadius: 8,
        color: disabled ? "#444" : color,
        cursor: disabled ? "not-allowed" : "pointer",
        fontSize: 12, letterSpacing: 0.5,
        transition: "all 0.2s",
        fontFamily: "'Courier New', monospace",
        textAlign: "left",
      }}
    >
      {children}
    </button>
  );
}
