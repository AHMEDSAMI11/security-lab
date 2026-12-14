#!/usr/bin/env bash
# =============================================================================
#  12-report-html.sh :: Markdown report -> standalone HTML (and PDF if able).
#
#  Prefers pandoc; falls back to a built-in renderer so the framework needs no
#  extra packages. PDF is produced only when a suitable engine is installed.
#
#  Usage:  12-report-html.sh [path/to/report.md]
#  Default: newest reports/pentest-report-*.md
# =============================================================================
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

MD="${1:-}"
[[ -n "${MD}" ]] || MD="$(ls -1t "${REPORTS_DIR}"/pentest-report-*.md 2>/dev/null | head -1 || true)"
[[ -n "${MD}" && -f "${MD}" ]] || die "no Markdown report found -- run 'make report' first (or pass a .md path)"

HTML="${MD%.md}.html"
PDF="${MD%.md}.pdf"
hdr "HTML report from ${MD}"

render_builtin() {
  python3 - "$MD" "$HTML" <<'PY'
import sys, re, html
md_path, out_path = sys.argv[1], sys.argv[2]

def inline(s):
    s = html.escape(s)
    s = re.sub(r'`([^`]+)`', r'<code>\1</code>', s)
    s = re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', s)
    s = re.sub(r'(?<!\*)\*([^*]+)\*(?!\*)', r'<em>\1</em>', s)
    s = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', r'<a href="\2">\1</a>', s)
    return s

def md_to_html(md):
    lines = md.split('\n'); out = []; i = 0; n = len(lines)
    while i < n:
        line = lines[i]
        if line.startswith('```'):
            i += 1; buf = []
            while i < n and not lines[i].startswith('```'):
                buf.append(html.escape(lines[i])); i += 1
            i += 1
            out.append('<pre><code>' + '\n'.join(buf) + '</code></pre>'); continue
        if line.lstrip().startswith('|') and i + 1 < n and re.match(r'^\s*\|[-:\s|]+\|\s*$', lines[i + 1]):
            header = [c.strip() for c in line.strip().strip('|').split('|')]; i += 2; rows = []
            while i < n and lines[i].lstrip().startswith('|'):
                rows.append([c.strip() for c in lines[i].strip().strip('|').split('|')]); i += 1
            t = ['<table><thead><tr>'] + ['<th>' + inline(h) + '</th>' for h in header] + ['</tr></thead><tbody>']
            for r in rows:
                t.append('<tr>' + ''.join('<td>' + inline(c) + '</td>' for c in r) + '</tr>')
            t.append('</tbody></table>'); out.append(''.join(t)); continue
        m = re.match(r'^(#{1,6})\s+(.*)$', line)
        if m:
            lvl = len(m.group(1)); out.append(f'<h{lvl}>{inline(m.group(2))}</h{lvl}>'); i += 1; continue
        if re.match(r'^\s*(-{3,}|\*{3,})\s*$', line):
            out.append('<hr/>'); i += 1; continue
        if line.startswith('>'):
            buf = []
            while i < n and lines[i].startswith('>'):
                buf.append(inline(lines[i][1:].strip())); i += 1
            out.append('<blockquote>' + '<br/>'.join(buf) + '</blockquote>'); continue
        if re.match(r'^\s*[-*]\s+', line):
            buf = []
            while i < n and re.match(r'^\s*[-*]\s+', lines[i]):
                buf.append('<li>' + inline(re.sub(r'^\s*[-*]\s+', '', lines[i])) + '</li>'); i += 1
            out.append('<ul>' + ''.join(buf) + '</ul>'); continue
        if re.match(r'^\s*\d+\.\s+', line):
            buf = []
            while i < n and re.match(r'^\s*\d+\.\s+', lines[i]):
                buf.append('<li>' + inline(re.sub(r'^\s*\d+\.\s+', '', lines[i])) + '</li>'); i += 1
            out.append('<ol>' + ''.join(buf) + '</ol>'); continue
        if not line.strip():
            i += 1; continue
        buf = []
        while i < n and lines[i].strip() and not (lines[i].startswith('#') or lines[i].startswith('```')
                or lines[i].startswith('>') or lines[i].lstrip().startswith('|')
                or re.match(r'^\s*[-*]\s+', lines[i]) or re.match(r'^\s*\d+\.\s+', lines[i])):
            buf.append(inline(lines[i])); i += 1
        out.append('<p>' + '<br/>'.join(buf) + '</p>')
    return '\n'.join(out)

body = md_to_html(open(md_path, errors='replace').read())
doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Lab Report</title>
<style>
 body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:900px;margin:0 auto;
   padding:32px 24px;color:#1c2027;line-height:1.55}}
 h1,h2,h3{{color:#0f172a;line-height:1.25}} h1{{border-bottom:2px solid #e2e8f0;padding-bottom:8px}}
 code{{background:#f1f5f9;padding:2px 5px;border-radius:4px;font-size:.9em}}
 pre{{background:#0f172a;color:#e2e8f0;padding:14px 16px;border-radius:8px;overflow:auto}}
 pre code{{background:none;color:inherit;padding:0}}
 table{{border-collapse:collapse;width:100%;margin:12px 0}}
 th,td{{border:1px solid #e2e8f0;padding:7px 10px;text-align:left}} th{{background:#f8fafc}}
 blockquote{{border-left:4px solid #94a3b8;margin:12px 0;padding:4px 14px;color:#475569}}
 a{{color:#2563eb}} hr{{border:none;border-top:1px solid #e2e8f0;margin:24px 0}}
</style></head><body>
{body}
</body></html>
"""
open(out_path, 'w').write(doc)
PY
}

if have pandoc; then
  info "rendering with pandoc"
  pandoc -f gfm -t html5 --standalone --metadata title="Security Lab Report" \
         --embed-resources "$MD" -o "$HTML" 2>/dev/null \
    || pandoc -f gfm -t html5 --standalone --self-contained "$MD" -o "$HTML" 2>/dev/null \
    || warn "pandoc failed -- falling back to the built-in renderer"
fi
if [[ ! -s "${HTML}" ]]; then
  info "rendering with the built-in converter"
  render_builtin
fi
[[ -s "${HTML}" ]] || die "failed to render HTML"
ok "HTML: ${HTML}"

if have pandoc && { have wkhtmltopdf || have weasyprint || have xelatex || have pdflatex; }; then
  info "rendering PDF with pandoc"
  pandoc -f gfm "$MD" -o "$PDF" 2>/dev/null && ok "PDF:  ${PDF}" || warn "pandoc PDF engine failed"
fi
if [[ ! -s "${PDF}" ]] && have weasyprint; then
  weasyprint "$HTML" "$PDF" 2>/dev/null && ok "PDF:  ${PDF}" || warn "weasyprint failed"
fi
if [[ ! -s "${PDF}" ]] && have wkhtmltopdf; then
  wkhtmltopdf -q "$HTML" "$PDF" 2>/dev/null && ok "PDF:  ${PDF}" || warn "wkhtmltopdf failed"
fi
if [[ ! -s "${PDF}" ]]; then
  warn "no PDF engine (pandoc+latex / weasyprint / wkhtmltopdf) installed -- HTML only"
fi
