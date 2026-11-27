#!/usr/bin/env python3
"""
InboxSec Python Email & Attachment Forensics Worker.
Uses Python's built-in email, zipfile, hashlib, and html.parser modules.
Treats all input as untrusted data; never executes attachments or macros.
"""

import base64
import email
import email.parser
import email.policy
import email.utils
import hashlib
import html
from html.parser import HTMLParser
import io
import json
import os
import posixpath
import re
import sys
import zipfile


URL_REGEX = re.compile(r'https?://[^\s<>"\'\)\]\}]+', re.IGNORECASE)
IP_REGEX = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

SUSPICIOUS_EXTENSIONS = {
    '.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.vbe',
    '.js', '.jse', '.wsf', '.wsh', '.hta', '.iso', '.img', '.lnk',
    '.docm', '.xlsm', '.pptm', '.dotm', '.xltm', '.jar', '.msi', '.reg'
}

ARCHIVE_EXTENSIONS = {'.zip', '.jar', '.docx', '.xlsx', '.pptx', '.docm', '.xlsm', '.pptm'}

MAGIC_SIGNATURES = [
    (b'%PDF-', 'PDF Document', 'application/pdf'),
    (b'MZ', 'Windows PE Executable (EXE/DLL)', 'application/x-dosexec'),
    (b'\x7fELF', 'Linux ELF Executable', 'application/x-elf'),
    (b'PK\x03\x04', 'ZIP / OOXML Container', 'application/zip'),
    (b'PK\x05\x06', 'Empty ZIP Archive', 'application/zip'),
    (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'Microsoft OLE2 Compound Document (Legacy Office)', 'application/x-ole-storage'),
    (b'\x89PNG\r\n\x1a\n', 'PNG Image', 'image/png'),
    (b'\xff\xd8\xff', 'JPEG Image', 'image/jpeg'),
    (b'GIF87a', 'GIF Image', 'image/gif'),
    (b'GIF89a', 'GIF Image', 'image/gif'),
    (b'Rar!\x1a\x07', 'RAR Archive', 'application/x-rar-compressed'),
    (b'7z\xbc\xaf\x27\x1c', '7-Zip Archive', 'application/x-7z-compressed'),
]


class LinkAndSafetyHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self._in_a = False
        self._current_href = ''
        self._current_text = []
        self.forms = []
        self.has_script = False
        self.has_iframe = False
        self.hidden_elements = 0

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        attr_map = {k.lower(): (v or '') for k, v in attrs}
        if t == 'a' and 'href' in attr_map:
            self._in_a = True
            self._current_href = attr_map['href'].strip()
            self._current_text = []
        elif t == 'form':
            self.forms.append(attr_map.get('action', '').strip())
        elif t == 'script':
            self.has_script = True
        elif t == 'iframe':
            self.has_iframe = True
        style = attr_map.get('style', '').lower()
        if 'display:none' in style.replace(' ', '') or 'visibility:hidden' in style.replace(' ', ''):
            self.hidden_elements += 1

    def handle_data(self, data):
        if self._in_a:
            self._current_text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == 'a' and self._in_a:
            text = ' '.join(''.join(self._current_text).split())
            if self._current_href:
                self.links.append({'href': self._current_href, 'display_text': text})
            self._in_a = False
            self._current_href = ''
            self._current_text = []


def sanitize_filename(name: str) -> str:
    base = os.path.basename(name or 'attachment.bin')
    cleaned = re.sub(r'[^A-Za-z0-9._-]', '_', base)
    return cleaned[:120] or 'attachment.bin'


def detect_magic_type(data: bytes, declared_mime: str, filename: str):
    magic_hex = data[:16].hex().upper()
    for sig, label, mime in MAGIC_SIGNATURES:
        if data.startswith(sig):
            if label == 'ZIP / OOXML Container':
                ext = os.path.splitext(filename.lower())[1]
                if ext in {'.docx', '.docm'}:
                    return 'Word OOXML Document', magic_hex
                if ext in {'.xlsx', '.xlsm'}:
                    return 'Excel OOXML Workbook', magic_hex
                if ext in {'.pptx', '.pptm'}:
                    return 'PowerPoint OOXML Presentation', magic_hex
            return label, magic_hex

    head_text = data[:512].lstrip().lower()
    if head_text.startswith(b'<!doctype html') or head_text.startswith(b'<html') or b'<script' in head_text:
        return 'HTML Document', magic_hex
    if head_text.startswith(b'from:') or head_text.startswith(b'received:') or head_text.startswith(b'return-path:'):
        return 'RFC822 Email Message (EML)', magic_hex
    if all(32 <= b <= 126 or b in (9, 10, 13) for b in data[:256]) and len(data) > 0:
        return f'Plain Text / Script ({declared_mime})', magic_hex
    return f'Binary / Unknown ({declared_mime})', magic_hex


def inspect_pdf_static(data: bytes):
    indicators = []
    embedded_urls = []
    metadata = {}
    limitations = ['Static token inspection only; encrypted object streams or obfuscated filters are not executed or decoded beyond plain tokens.']
    text_view = data.decode('latin-1', errors='ignore')

    tokens = [
        ('/JavaScript', 'Contains /JavaScript action token'),
        ('/JS', 'Contains /JS script reference'),
        ('/OpenAction', 'Contains /OpenAction automatic trigger'),
        ('/AA', 'Contains /AA additional actions trigger'),
        ('/Launch', 'Contains /Launch external application trigger'),
        ('/EmbeddedFile', 'Contains /EmbeddedFile payload'),
        ('/RichMedia', 'Contains /RichMedia embedded object'),
        ('/AcroForm', 'Contains /AcroForm interactive form'),
    ]
    for tok, desc in tokens:
        if tok in text_view:
            indicators.append(desc)

    for m in URL_REGEX.findall(text_view):
        clean_u = m.rstrip(').,;>"\'')
        if clean_u not in embedded_urls:
            embedded_urls.append(clean_u)

    for field in ('Producer', 'Creator', 'Author', 'Title', 'CreationDate', 'ModDate'):
        m = re.search(rf'/{field}\s*\(([^)]{{1,160}})\)', text_view)
        if m:
            metadata[field] = m.group(1)

    return indicators, embedded_urls[:50], metadata, limitations


def inspect_zip_or_ooxml(data: bytes, filename: str):
    entries = []
    macro_indicators = []
    static_indicators = []
    embedded_urls = []
    limitations = []
    ext = os.path.splitext(filename.lower())[1]

    MAX_ENTRIES = 250
    MAX_UNCOMPRESSED_SUM = 50 * 1024 * 1024

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            total_uncompressed = 0
            for idx, info in enumerate(zf.infolist()):
                if idx >= MAX_ENTRIES:
                    limitations.append(f'Archive listing truncated at {MAX_ENTRIES} entries for safety.')
                    break
                total_uncompressed += max(0, info.file_size)
                if total_uncompressed > MAX_UNCOMPRESSED_SUM:
                    static_indicators.append('High uncompressed size total (>50 MB); potential zip-bomb ratio')
                    break

                norm_name = posixpath.normpath(info.filename.replace('\\', '/'))
                is_traversal = norm_name.startswith('..') or info.filename.startswith('/') or ':' in info.filename[:3]
                if is_traversal:
                    static_indicators.append(f'Path traversal attempt in archive entry: {info.filename}')

                entry_ext = os.path.splitext(info.filename.lower())[1]
                nested_archive = entry_ext in ARCHIVE_EXTENSIONS or entry_ext in {'.rar', '.7z', '.tar', '.gz'}
                susp_ext = entry_ext in SUSPICIOUS_EXTENSIONS

                if 'vbaproject.bin' in info.filename.lower():
                    macro_indicators.append(f'VBA Macro binary detected: {info.filename}')
                if susp_ext:
                    static_indicators.append(f'Executable or script file inside archive: {info.filename}')
                if nested_archive:
                    static_indicators.append(f'Nested archive inside container: {info.filename}')

                entries.append({
                    'name': info.filename,
                    'size': info.file_size,
                    'compressed_size': info.compress_size,
                    'is_dir': info.is_dir(),
                    'nested_archive': nested_archive,
                    'suspicious_extension': susp_ext,
                })

                # Safe bounded URL extraction from XML inside OOXML or small text files
                if not info.is_dir() and info.file_size <= 512 * 1024 and entry_ext in {'.xml', '.rels', '.txt', '.html', '.htm'}:
                    try:
                        with zf.open(info) as ef:
                            content = ef.read(512 * 1024).decode('utf-8', errors='ignore')
                            for u in URL_REGEX.findall(content):
                                if 'schemas.openxmlformats.org' in u or 'schemas.microsoft.com' in u or 'w3.org' in u:
                                    continue
                                clean_u = u.rstrip(').,;>"\'')
                                if clean_u not in embedded_urls:
                                    embedded_urls.append(clean_u)
                    except Exception:
                        pass
    except zipfile.BadZipFile:
        static_indicators.append('Corrupt or malformed ZIP/OOXML structure')
    except RuntimeError as e:
        if 'encrypted' in str(e).lower():
            static_indicators.append('Password-encrypted archive; inner files cannot be inspected statically')
        else:
            static_indicators.append(f'Archive inspection warning: {str(e)}')

    if ext in {'.docm', '.xlsm', '.pptm'} and not macro_indicators:
        macro_indicators.append(f'Macro-enabled Office extension ({ext}) declared')

    return entries, macro_indicators, static_indicators, embedded_urls[:50], limitations


def analyze_attachment_bytes(data: bytes, filename: str, declared_mime: str, content_disposition=None, is_inline=False):
    sha256 = hashlib.sha256(data).hexdigest()
    safe_name = sanitize_filename(filename)
    detected_type, magic_hex = detect_magic_type(data, declared_mime, filename)
    metadata = {}
    archive_entries = []
    embedded_urls = []
    macro_indicators = []
    static_indicators = []
    limitations = ['Dynamic behavioral execution is disabled; static analysis only.']

    ext = os.path.splitext(filename.lower())[1]
    if ext in SUSPICIOUS_EXTENSIONS:
        static_indicators.append(f'High-risk file extension: {ext}')

    if data.startswith(b'MZ'):
        static_indicators.append('Windows Portable Executable (PE) magic header detected')
    elif data.startswith(b'\x7fELF'):
        static_indicators.append('ELF binary magic header detected')
    elif data.startswith(b'%PDF-'):
        pdf_ind, pdf_urls, pdf_meta, pdf_lim = inspect_pdf_static(data)
        static_indicators.extend(pdf_ind)
        embedded_urls.extend(pdf_urls)
        metadata.update(pdf_meta)
        limitations.extend(pdf_lim)
    elif data.startswith(b'PK\x03\x04'):
        entries, macros, zip_ind, zip_urls, zip_lim = inspect_zip_or_ooxml(data, filename)
        archive_entries = entries
        macro_indicators.extend(macros)
        static_indicators.extend(zip_ind)
        embedded_urls.extend(zip_urls)
        limitations.extend(zip_lim)
    elif data.startswith(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'):
        if b'VBA' in data or b'_VBA_PROJECT' in data:
            macro_indicators.append('OLE2 VBA macro stream signature detected')
        limitations.append('Legacy OLE2 binary inspected by signature/strings only.')
    elif 'HTML' in detected_type or ext in {'.html', '.htm'}:
        text = data.decode('utf-8', errors='ignore')
        hp = LinkAndSafetyHTMLParser()
        try:
            hp.feed(text)
        except Exception:
            pass
        for lk in hp.links:
            if lk['href'] not in embedded_urls:
                embedded_urls.append(lk['href'])
        if hp.has_script:
            static_indicators.append('Embedded <script> tag inside HTML attachment')
        if hp.forms:
            static_indicators.append(f'HTML attachment contains credential/data form ({len(hp.forms)} form(s))')

    # Extension vs Magic mismatch check
    if ext == '.pdf' and not data.startswith(b'%PDF-'):
        static_indicators.append(f'Extension/magic mismatch: declared .pdf but magic bytes indicate {detected_type}')
    if ext in {'.jpg', '.jpeg', '.png', '.gif'} and ('Executable' in detected_type or 'HTML' in detected_type or 'ZIP' in detected_type):
        static_indicators.append(f'Disguised file: image extension {ext} but content is {detected_type}')

    return {
        'filename': filename,
        'safe_filename': safe_name,
        'declared_mime': declared_mime,
        'detected_type': detected_type,
        'magic_bytes_hex': magic_hex,
        'sha256': sha256,
        'size_bytes': len(data),
        'content_disposition': content_disposition,
        'is_inline': is_inline,
        'content_base64': base64.b64encode(data).decode('ascii'),
        'archive_entries': archive_entries,
        'embedded_urls': embedded_urls[:50],
        'macro_indicators': macro_indicators,
        'static_indicators': static_indicators,
        'metadata': metadata,
        'limitations': limitations,
    }


def sanitize_html_for_preview(raw_html: str) -> str:
    # Strip script/style/iframe/object/on* handlers for safe preview storage
    cleaned = re.sub(r'<(script|iframe|object|embed|applet|meta|base)[^>]*>.*?</\1>', '', raw_html, flags=re.IGNORECASE | re.DOTALL)
    cleaned = re.sub(r'<(script|iframe|object|embed|applet|meta|base)[^>]*/?>', '', cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r'\son[a-z]+\s*=\s*("[^"]*"|\'[^\']*\'|[^\s>]+)', '', cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r'javascript\s*:', 'blocked-javascript:', cleaned, flags=re.IGNORECASE)
    return cleaned


def extract_address_list(header_vals):
    if not header_vals:
        return []
    joined = ', '.join(str(v) for v in header_vals if v)
    pairs = email.utils.getaddresses([joined])
    result = []
    for name, addr in pairs:
        if addr:
            result.append(f'{name} <{addr}>'.strip() if name else addr)
        elif name:
            result.append(name)
    return result


def parse_email_bytes(raw_bytes: bytes):
    warnings = []
    try:
        msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_bytes)
    except Exception as e:
        warnings.append(f'Primary MIME parser warning (fell back to compat32): {str(e)}')
        msg = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(raw_bytes)

    headers = []
    x_headers = []
    received_headers = []
    auth_results = []
    received_spf = []
    dkim_signatures = []

    for k, v in msg.raw_items():
        val_str = str(v)
        headers.append({'name': k, 'value': val_str})
        kl = k.lower()
        if kl.startswith('x-'):
            x_headers.append({'name': k, 'value': val_str})
        if kl == 'received':
            received_headers.append(val_str)
        elif kl == 'authentication-results':
            auth_results.append(val_str)
        elif kl == 'received-spf':
            received_spf.append(val_str)
        elif kl == 'dkim-signature':
            dkim_signatures.append(val_str)

    def get_single(name):
        val = msg.get(name)
        return str(val).strip() if val is not None else None

    x_orig_ip = get_single('X-Originating-IP')
    if x_orig_ip:
        m = IP_REGEX.search(x_orig_ip)
        if m:
            x_orig_ip = m.group(0)

    body_text_parts = []
    body_html_parts = []
    inline_images = []
    attachments = []
    nested_emails = []

    def walk_mime(part, depth=0):
        ctype = (part.get_content_type() or 'application/octet-stream').lower()
        cdisp = part.get_content_disposition()
        fname = part.get_filename()
        cid = part.get('Content-ID')

        if ctype == 'message/rfc822':
            payload = part.get_payload()
            if isinstance(payload, list):
                for submsg in payload:
                    sub_bytes = submsg.as_bytes() if hasattr(submsg, 'as_bytes') else b''
                    sub_urls = URL_REGEX.findall(sub_bytes.decode('utf-8', errors='ignore'))
                    nested_emails.append({
                        'subject': str(submsg.get('Subject')) if submsg.get('Subject') else None,
                        'from_addr': str(submsg.get('From')) if submsg.get('From') else None,
                        'message_id': str(submsg.get('Message-ID')) if submsg.get('Message-ID') else None,
                        'urls': list(dict.fromkeys(sub_urls))[:30],
                    })
                    if depth < 3:
                        walk_mime(submsg, depth + 1)
            return

        if part.is_multipart():
            node = {'content_type': ctype, 'children': []}
            for sub in part.iter_parts():
                node['children'].append(walk_mime(sub, depth + 1))
            return node

        try:
            payload_bytes = part.get_payload(decode=True)
        except Exception as e:
            warnings.append(f'Failed decoding MIME part ({ctype}): {str(e)}')
            payload_bytes = b''

        if payload_bytes is None:
            payload_bytes = b''

        is_attachment = (cdisp == 'attachment') or (fname is not None and ctype not in ('text/plain', 'text/html'))
        is_inline_img = (cdisp == 'inline' or cid is not None) and ctype.startswith('image/')

        if is_inline_img:
            inline_images.append({
                'filename': fname or f'inline_{len(inline_images)+1}.{ctype.split("/")[-1]}',
                'content_id': str(cid).strip('<> ') if cid else None,
                'mime_type': ctype,
                'size_bytes': len(payload_bytes),
                'sha256': hashlib.sha256(payload_bytes).hexdigest(),
            })

        if is_attachment:
            attachments.append(
                analyze_attachment_bytes(
                    payload_bytes,
                    fname or f'attachment_{len(attachments)+1}.bin',
                    ctype,
                    content_disposition=cdisp,
                    is_inline=(cdisp == 'inline'),
                )
            )
        elif ctype == 'text/plain':
            charset = part.get_content_charset() or 'utf-8'
            try:
                body_text_parts.append(payload_bytes.decode(charset, errors='replace'))
            except LookupError:
                body_text_parts.append(payload_bytes.decode('utf-8', errors='replace'))
        elif ctype == 'text/html':
            charset = part.get_content_charset() or 'utf-8'
            try:
                body_html_parts.append(payload_bytes.decode(charset, errors='replace'))
            except LookupError:
                body_html_parts.append(payload_bytes.decode('utf-8', errors='replace'))
        elif fname:
            attachments.append(
                analyze_attachment_bytes(
                    payload_bytes,
                    fname,
                    ctype,
                    content_disposition=cdisp,
                    is_inline=(cdisp == 'inline'),
                )
            )

        return {'content_type': ctype, 'filename': fname, 'size_bytes': len(payload_bytes), 'disposition': cdisp}

    mime_structure = walk_mime(msg)
    body_text = '\n'.join(body_text_parts).strip()
    body_html_raw = '\n'.join(body_html_parts).strip()

    hp = LinkAndSafetyHTMLParser()
    if body_html_raw:
        try:
            hp.feed(body_html_raw)
        except Exception as e:
            warnings.append(f'HTML link parser warning: {str(e)}')

    if hp.has_script:
        warnings.append('HTML body contained <script> elements (stripped in safe preview).')
    if hp.forms:
        warnings.append(f'HTML body contained {len(hp.forms)} <form> element(s).')
    if hp.hidden_elements > 0:
        warnings.append(f'HTML body contained {hp.hidden_elements} hidden DOM element(s).')

    text_urls = []
    for u in URL_REGEX.findall(body_text):
        clean_u = u.rstrip(').,;>"\'')
        if clean_u not in text_urls:
            text_urls.append(clean_u)
    if body_html_raw:
        # Also catch raw URLs in HTML outside anchor tags
        for u in URL_REGEX.findall(html.unescape(body_html_raw)):
            clean_u = u.rstrip(').,;>"\'')
            if clean_u not in text_urls:
                text_urls.append(clean_u)

    return {
        'headers': headers,
        'from_addr': get_single('From'),
        'to_addrs': extract_address_list(msg.get_all('To', [])),
        'cc_addrs': extract_address_list(msg.get_all('Cc', [])),
        'bcc_addrs': extract_address_list(msg.get_all('Bcc', [])),
        'subject': get_single('Subject'),
        'date_header': get_single('Date'),
        'message_id': get_single('Message-ID'),
        'reply_to': get_single('Reply-To'),
        'return_path': get_single('Return-Path'),
        'received_headers': received_headers,
        'authentication_results': auth_results,
        'received_spf': received_spf,
        'dkim_signatures': dkim_signatures,
        'mime_version': get_single('MIME-Version'),
        'content_type': get_single('Content-Type'),
        'x_originating_ip': x_orig_ip,
        'x_headers': x_headers,
        'body_text': body_text,
        'body_html_raw': body_html_raw,
        'body_html_sanitized': sanitize_html_for_preview(body_html_raw),
        'html_links': hp.links[:150],
        'extracted_text_urls': text_urls[:150],
        'inline_images': inline_images,
        'attachments': attachments,
        'nested_emails': nested_emails,
        'mime_structure': mime_structure,
        'parse_warnings': warnings,
    }


def main():
    raw_stdin = sys.stdin.read()
    req = json.loads(raw_stdin)
    mode = req.get('mode', 'email')

    if mode == 'email':
        raw_b64 = req.get('raw_base64', '')
        raw_bytes = base64.b64decode(raw_b64)
        out = parse_email_bytes(raw_bytes)
        sys.stdout.write(json.dumps(out))
    elif mode == 'attachment':
        raw_b64 = req.get('raw_base64', '')
        raw_bytes = base64.b64decode(raw_b64)
        out = analyze_attachment_bytes(
            raw_bytes,
            req.get('filename', 'sample.bin'),
            req.get('declared_mime', 'application/octet-stream'),
        )
        sys.stdout.write(json.dumps(out))
    else:
        raise ValueError(f'Unsupported mode: {mode}')


if __name__ == '__main__':
    main()
