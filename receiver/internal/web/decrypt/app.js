(() => {
  "use strict";

  const MAGIC = [0x4d, 0x52, 0x4c, 0x31]; // "MRL1"
  const HEADER_LEN = 6;
  const IV_LEN = 12;

  let currentEmlBytes = null;
  let currentEmlName = "decrypted.eml";
  let attachmentURLs = [];

  function pemToDer(pem) {
    const cleaned = pem
      .replace(/-----BEGIN [^-]+-----/g, "")
      .replace(/-----END [^-]+-----/g, "")
      .replace(/\s+/g, "");
    if (!cleaned) {
      throw new Error("私钥内容为空。");
    }
    const bin = atob(cleaned);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes.buffer;
  }

  async function importPrivateKey(pem) {
    if (pem.includes("BEGIN RSA PRIVATE KEY")) {
      throw new Error("检测到 PKCS#1 (RSA PRIVATE KEY) 格式，请使用 PKCS#8 (BEGIN PRIVATE KEY) 格式的 private.pem。");
    }
    const der = pemToDer(pem);
    return crypto.subtle.importKey(
      "pkcs8",
      der,
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["decrypt"],
    );
  }

  async function decryptMRL1(privateKey, encBytes) {
    if (encBytes.byteLength < HEADER_LEN + IV_LEN + 16) {
      throw new Error("密文长度不足，不是有效的 MRL1 文件。");
    }
    for (let i = 0; i < 4; i++) {
      if (encBytes[i] !== MAGIC[i]) {
        throw new Error("文件头 Magic 不是 MRL1，无法解密。");
      }
    }
    const view = new DataView(encBytes.buffer, encBytes.byteOffset, encBytes.byteLength);
    const keyLen = view.getUint16(4, false);
    const ivOffset = HEADER_LEN + keyLen;
    const ctOffset = ivOffset + IV_LEN;
    if (ctOffset + 16 > encBytes.byteLength) {
      throw new Error("密文头声明的密钥长度越界。");
    }

    const encryptedKey = encBytes.subarray(HEADER_LEN, ivOffset);
    const iv = encBytes.subarray(ivOffset, ctOffset);
    const ciphertext = encBytes.subarray(ctOffset);

    const aesKeyRaw = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, privateKey, encryptedKey);
    const aesKey = await crypto.subtle.importKey("raw", aesKeyRaw, { name: "AES-GCM" }, false, ["decrypt"]);
    const plaintextBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ciphertext);
    const plaintext = new Uint8Array(plaintextBuf);

    if (plaintext.byteLength < 4) {
      throw new Error("解密后载荷长度异常。");
    }
    const ptView = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
    const metaLen = ptView.getUint32(0, false);
    if (4 + metaLen > plaintext.byteLength) {
      throw new Error("解密后元数据长度越界。");
    }
    const metaBytes = plaintext.subarray(4, 4 + metaLen);
    const rawEmail = plaintext.subarray(4 + metaLen);
    const meta = JSON.parse(new TextDecoder("utf-8").decode(metaBytes));
    return { meta, rawEmail };
  }

  // ---- Lightweight offline RFC 5322 / MIME parser ----

  function indexOfBytes(haystack, needle, start = 0) {
    outer: for (let i = start; i <= haystack.length - needle.length; i++) {
      for (let j = 0; j < needle.length; j++) {
        if (haystack[i + j] !== needle[j]) continue outer;
      }
      return i;
    }
    return -1;
  }

  function splitHeadersBody(bytes) {
    const crlfcrlf = [13, 10, 13, 10];
    const lflf = [10, 10];
    const i1 = indexOfBytes(bytes, crlfcrlf);
    const i2 = indexOfBytes(bytes, lflf);
    if (i1 !== -1 && (i2 === -1 || i1 < i2)) {
      return { headerBytes: bytes.subarray(0, i1), bodyBytes: bytes.subarray(i1 + 4) };
    }
    if (i2 !== -1) {
      return { headerBytes: bytes.subarray(0, i2), bodyBytes: bytes.subarray(i2 + 2) };
    }
    return { headerBytes: bytes, bodyBytes: new Uint8Array(0) };
  }

  function decodeWithCharset(bytes, charset) {
    const cs = (charset || "utf-8").trim().toLowerCase();
    try {
      return new TextDecoder(cs).decode(bytes);
    } catch {
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    }
  }

  function parseHeaders(headerBytes) {
    const raw = new TextDecoder("latin1").decode(headerBytes);
    const unfolded = raw.replace(/\r?\n[ \t]+/g, " ");
    const map = {};
    for (const line of unfolded.split(/\r?\n/)) {
      const idx = line.indexOf(":");
      if (idx <= 0) continue;
      const key = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      if (!(key in map)) {
        map[key] = val;
      }
    }
    return map;
  }

  function decodeBase64ToBytes(str) {
    const cleaned = str.replace(/\s+/g, "");
    try {
      const bin = atob(cleaned);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    } catch {
      return new TextEncoder().encode(str);
    }
  }

  function decodeQuotedPrintableToBytes(str) {
    const joined = str.replace(/=\r?\n/g, "");
    const out = [];
    for (let i = 0; i < joined.length; i++) {
      if (joined[i] === "=" && i + 2 < joined.length && /^[0-9A-Fa-f]{2}$/.test(joined.slice(i + 1, i + 3))) {
        out.push(parseInt(joined.slice(i + 1, i + 3), 16));
        i += 2;
      } else {
        out.push(joined.charCodeAt(i) & 0xff);
      }
    }
    return new Uint8Array(out);
  }

  function decodeRFC2047(value) {
    if (!value) return "";
    return value.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (_m, charset, enc, data) => {
      if (enc.toLowerCase() === "b") {
        return decodeWithCharset(decodeBase64ToBytes(data), charset);
      }
      const qData = data.replace(/_/g, " ");
      return decodeWithCharset(decodeQuotedPrintableToBytes(qData), charset);
    });
  }

  function parseHeaderParams(value) {
    if (!value) return { main: "", params: {} };
    const parts = value.split(";");
    const main = parts[0].trim().toLowerCase();
    const params = {};
    for (let i = 1; i < parts.length; i++) {
      const seg = parts[i].trim();
      const eq = seg.indexOf("=");
      if (eq <= 0) continue;
      const k = seg.slice(0, eq).trim().toLowerCase();
      let v = seg.slice(eq + 1).trim();
      if (v.startsWith('"') && v.endsWith('"') && v.length >= 2) {
        v = v.slice(1, -1).replace(/\\(.)/g, "$1");
      }
      params[k] = v;
    }
    // Reassemble RFC 2231 continuations (e.g. filename*0="...", filename*1="...")
    for (const base of ["filename", "name"]) {
      if (params[base]) continue;
      const singleStar = params[base + "*"];
      if (singleStar) {
        const parts2 = singleStar.split("'");
        const encoded = parts2.length >= 3 ? parts2.slice(2).join("'") : singleStar;
        try {
          params[base] = decodeURIComponent(encoded);
        } catch {
          params[base] = encoded;
        }
        continue;
      }
      let combined = "";
      for (let idx = 0; ; idx++) {
        if (base + "*" + idx in params) {
          combined += params[base + "*" + idx];
        } else if (base + "*" + idx + "*" in params) {
          let segVal = params[base + "*" + idx + "*"];
          if (idx === 0) {
            const p = segVal.split("'");
            if (p.length >= 3) segVal = p.slice(2).join("'");
          }
          try {
            combined += decodeURIComponent(segVal);
          } catch {
            combined += segVal;
          }
        } else {
          break;
        }
      }
      if (combined) params[base] = combined;
    }
    return { main, params };
  }

  function decodeBodyTransfer(bodyBytes, cte) {
    const enc = (cte || "").trim().toLowerCase();
    if (enc === "base64") {
      return decodeBase64ToBytes(new TextDecoder("latin1").decode(bodyBytes));
    }
    if (enc === "quoted-printable") {
      return decodeQuotedPrintableToBytes(new TextDecoder("latin1").decode(bodyBytes));
    }
    return bodyBytes;
  }

  function splitMultipart(bodyBytes, boundary) {
    const delim = new TextEncoder().encode("--" + boundary);
    const parts = [];
    let pos = indexOfBytes(bodyBytes, delim, 0);
    while (pos !== -1) {
      const after = pos + delim.length;
      // End boundary "--boundary--"
      if (bodyBytes[after] === 45 && bodyBytes[after + 1] === 45) break;
      let start = after;
      if (bodyBytes[start] === 13 && bodyBytes[start + 1] === 10) start += 2;
      else if (bodyBytes[start] === 10) start += 1;

      const next = indexOfBytes(bodyBytes, delim, start);
      if (next === -1) break;
      let end = next;
      if (end >= 2 && bodyBytes[end - 2] === 13 && bodyBytes[end - 1] === 10) end -= 2;
      else if (end >= 1 && bodyBytes[end - 1] === 10) end -= 1;

      parts.push(bodyBytes.subarray(start, end));
      pos = next;
    }
    return parts;
  }

  function parseMimeEntity(entityBytes, result) {
    const { headerBytes, bodyBytes } = splitHeadersBody(entityBytes);
    const headers = parseHeaders(headerBytes);
    const ct = parseHeaderParams(headers["content-type"] || "text/plain; charset=utf-8");
    const cd = parseHeaderParams(headers["content-disposition"] || "");
    const cte = headers["content-transfer-encoding"] || "";

    if (ct.main.startsWith("multipart/") && ct.params.boundary) {
      for (const part of splitMultipart(bodyBytes, ct.params.boundary)) {
        parseMimeEntity(part, result);
      }
      return;
    }

    const decodedBytes = decodeBodyTransfer(bodyBytes, cte);
    const filename = decodeRFC2047(cd.params.filename || ct.params.name || "");
    const isAttachment = cd.main === "attachment" || (filename && ct.main !== "text/plain" && ct.main !== "text/html");

    if (isAttachment) {
      result.attachments.push({
        filename: filename || "attachment.bin",
        type: ct.main || "application/octet-stream",
        bytes: decodedBytes,
      });
      return;
    }

    if (ct.main === "text/html" && !result.html) {
      result.html = decodeWithCharset(decodedBytes, ct.params.charset);
    } else if (ct.main === "text/plain" && !result.text) {
      result.text = decodeWithCharset(decodedBytes, ct.params.charset);
    } else if (!result.text && !result.html) {
      result.text = decodeWithCharset(decodedBytes, ct.params.charset);
    }
  }

  function parseEmail(rawBytes) {
    const { headerBytes } = splitHeadersBody(rawBytes);
    const headers = parseHeaders(headerBytes);
    const result = {
      subject: decodeRFC2047(headers["subject"] || "(无主题)"),
      from: decodeRFC2047(headers["from"] || "-"),
      to: decodeRFC2047(headers["to"] || "-"),
      date: headers["date"] || "-",
      text: "",
      html: "",
      attachments: [],
    };
    parseMimeEntity(rawBytes, result);
    return result;
  }

  // ---- UI wiring ----

  function escapeHtml(s) {
    return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function wrapSandboxedHtml(html) {
    const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">`;
    return `<!doctype html><html><head><meta charset="utf-8">${csp}<style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;padding:12px;color:#111;background:#fff;word-break:break-word;}img{max-width:100%;height:auto;}</style></head><body>${html}</body></html>`;
  }

  if (typeof document !== "undefined") {
    const els = {
      keyFile: document.getElementById("key-file"),
      keyFileName: document.getElementById("key-file-name"),
      keyText: document.getElementById("key-text"),
      dropZone: document.getElementById("drop-zone"),
      encFile: document.getElementById("enc-file"),
      encLabel: document.getElementById("enc-label"),
      decryptBtn: document.getElementById("decrypt-btn"),
      clearBtn: document.getElementById("clear-btn"),
      errorBox: document.getElementById("error-box"),
      resultSection: document.getElementById("result-section"),
      downloadEmlBtn: document.getElementById("download-eml-btn"),
      metaSubject: document.getElementById("meta-subject"),
      metaFrom: document.getElementById("meta-from"),
      metaTo: document.getElementById("meta-to"),
      metaDate: document.getElementById("meta-date"),
      metaId: document.getElementById("meta-id"),
      metaEnvelope: document.getElementById("meta-envelope"),
      attachmentsBox: document.getElementById("attachments-box"),
      attachmentsList: document.getElementById("attachments-list"),
      htmlFrame: document.getElementById("html-frame"),
      textView: document.getElementById("text-view"),
      rawView: document.getElementById("raw-view"),
      offlineBadge: document.getElementById("offline-badge"),
    };

    const showError = (msg) => {
      els.errorBox.textContent = msg;
      els.errorBox.classList.remove("hidden");
    };

    const clearError = () => {
      els.errorBox.textContent = "";
      els.errorBox.classList.add("hidden");
    };

    const revokeAttachments = () => {
      for (const u of attachmentURLs) URL.revokeObjectURL(u);
      attachmentURLs = [];
    };

    const setTab = (name) => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
      document.getElementById("panel-html").classList.toggle("hidden", name !== "html");
      document.getElementById("panel-text").classList.toggle("hidden", name !== "text");
      document.getElementById("panel-raw").classList.toggle("hidden", name !== "raw");
    };

    els.keyFile.addEventListener("change", async () => {
      const f = els.keyFile.files && els.keyFile.files[0];
      if (!f) return;
      els.keyFileName.textContent = f.name;
      els.keyText.value = await f.text();
    });

    const updateEncLabel = () => {
      const f = els.encFile.files && els.encFile.files[0];
      els.encLabel.textContent = f ? `已选择：${f.name}（${f.size.toLocaleString()} bytes）` : "点击选择或拖拽 .enc 文件到这里";
    };
    els.encFile.addEventListener("change", updateEncLabel);

    els.dropZone.addEventListener("dragover", (e) => {
      e.preventDefault();
      els.dropZone.classList.add("dragover");
    });
    els.dropZone.addEventListener("dragleave", () => els.dropZone.classList.remove("dragover"));
    els.dropZone.addEventListener("drop", (e) => {
      e.preventDefault();
      els.dropZone.classList.remove("dragover");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        els.encFile.files = e.dataTransfer.files;
        updateEncLabel();
      }
    });

    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => setTab(btn.dataset.tab));
    });

    els.decryptBtn.addEventListener("click", async () => {
      clearError();
      revokeAttachments();
      try {
        const pem = els.keyText.value.trim();
        if (!pem) {
          throw new Error("请先上传或粘贴 private.pem。");
        }
        const encFile = els.encFile.files && els.encFile.files[0];
        if (!encFile) {
          throw new Error("请先选择一个 .enc 文件。");
        }
        const privKey = await importPrivateKey(pem);
        const encBytes = new Uint8Array(await encFile.arrayBuffer());
        const { meta, rawEmail } = await decryptMRL1(privKey, encBytes);

        currentEmlBytes = rawEmail;
        currentEmlName = `${meta.id || "decrypted"}.eml`;

        const parsed = parseEmail(rawEmail);
        els.metaSubject.textContent = parsed.subject;
        els.metaFrom.textContent = parsed.from;
        els.metaTo.textContent = parsed.to;
        els.metaDate.textContent = parsed.date;
        els.metaId.textContent = meta.id || "-";
        els.metaEnvelope.textContent = `${meta.from || ""} → ${meta.to || ""}`;

        els.attachmentsList.innerHTML = "";
        if (parsed.attachments.length > 0) {
          for (const att of parsed.attachments) {
            const url = URL.createObjectURL(new Blob([att.bytes], { type: att.type }));
            attachmentURLs.push(url);
            const li = document.createElement("li");
            const a = document.createElement("a");
            a.href = url;
            a.download = att.filename;
            a.textContent = `${att.filename} (${att.bytes.byteLength.toLocaleString()} B)`;
            li.appendChild(a);
            els.attachmentsList.appendChild(li);
          }
          els.attachmentsBox.classList.remove("hidden");
        } else {
          els.attachmentsBox.classList.add("hidden");
        }

        const htmlContent = parsed.html || `<pre>${escapeHtml(parsed.text || "(无正文)")}</pre>`;
        els.htmlFrame.setAttribute("srcdoc", wrapSandboxedHtml(htmlContent));
        els.textView.textContent = parsed.text || "(无纯文本正文)";
        els.rawView.textContent = new TextDecoder("utf-8", { fatal: false }).decode(rawEmail);
        setTab(parsed.html ? "html" : "text");
        els.resultSection.classList.remove("hidden");
      } catch (err) {
        showError(err instanceof Error ? err.message : String(err));
      }
    });

    els.downloadEmlBtn.addEventListener("click", () => {
      if (!currentEmlBytes) return;
      const url = URL.createObjectURL(new Blob([currentEmlBytes], { type: "message/rfc822" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = currentEmlName;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });

    els.clearBtn.addEventListener("click", () => {
      clearError();
      revokeAttachments();
      currentEmlBytes = null;
      els.keyFile.value = "";
      els.keyFileName.textContent = "未选择文件";
      els.keyText.value = "";
      els.encFile.value = "";
      els.encLabel.textContent = "点击选择或拖拽 .enc 文件到这里";
      els.htmlFrame.setAttribute("srcdoc", "");
      els.textView.textContent = "";
      els.rawView.textContent = "";
      els.attachmentsList.innerHTML = "";
      els.attachmentsBox.classList.add("hidden");
      els.resultSection.classList.add("hidden");
    });

    if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost" || location.hostname === "127.0.0.1")) {
      navigator.serviceWorker
        .register("./sw.js")
        .then(() => {
          els.offlineBadge.textContent = "已缓存 · 可完全离线";
        })
        .catch(() => {
          els.offlineBadge.textContent = "本地运行 · 零网络";
        });
    } else {
      els.offlineBadge.textContent = "本地运行 · 零网络";
    }
  }

  // Optional Node.js export for automated testing
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { importPrivateKey, decryptMRL1, parseEmail };
  }
})();
