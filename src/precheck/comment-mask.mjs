export function maskComments(filePath, lines) {
  const lower = (filePath || '').toLowerCase();

  if (lower.endsWith('.md') || lower.endsWith('.markdown') || lower.endsWith('.txt')) {
    return lines.map((entry) => ({
      line: entry.line,
      raw: entry.text,
      masked: ''
    }));
  }

  const isPython = lower.endsWith('.py');
  let inBlockComment = false;
  let pyDocDelimiter = null;

  return lines.map((entry) => {
    const raw = entry.text;
    let out = '';
    let i = 0;

    if (isPython) {
      if (pyDocDelimiter) {
        const endIdx = raw.indexOf(pyDocDelimiter);
        if (endIdx === -1) {
          return { line: entry.line, raw, masked: '' };
        }
        pyDocDelimiter = null;
        i = endIdx + 3;
      }

      if (raw.trimStart().startsWith('#')) {
        return { line: entry.line, raw, masked: '' };
      }

      while (i < raw.length) {
        if (raw[i] === '#') break;
        const triple = raw.slice(i, i + 3);
        if (triple === '"""' || triple === "'''") {
          const closeIdx = raw.indexOf(triple, i + 3);
          if (closeIdx === -1) {
            pyDocDelimiter = triple;
            out += ' ';
            i = raw.length;
            break;
          }
          out += ' ';
          i = closeIdx + 3;
          continue;
        }
        out += raw[i];
        i++;
      }

      return { line: entry.line, raw, masked: out };
    }

    while (i < raw.length) {
      if (inBlockComment) {
        const endIdx = raw.indexOf('*/', i);
        if (endIdx === -1) {
          return { line: entry.line, raw, masked: out };
        }
        inBlockComment = false;
        out += ' ';
        i = endIdx + 2;
        continue;
      }

      if (raw[i] === '/' && raw[i + 1] === '/') break;
      if (raw[i] === '/' && raw[i + 1] === '*') {
        inBlockComment = true;
        out += ' ';
        i += 2;
        continue;
      }
      out += raw[i];
      i++;
    }

    return { line: entry.line, raw, masked: out };
  });
}
