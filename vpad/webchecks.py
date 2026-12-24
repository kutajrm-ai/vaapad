"""Static HTML checks with location-only evidence; no browser or network claims."""

import posixpath
from html.parser import HTMLParser
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__(convert_charrefs=True)
        self.path = path
        self.issues, self.links, self.ids = [], [], set()
        self.labels, self.inputs = set(), []
        self.in_label = self.in_title = 0
        self.title = ''
        self.lang = self.description = False
        self.forms = []

    def issue(self, code, domain, title, line=None):
        if len(self.issues) >= 2000:
            raise ValueError('Static HTML observation budget exceeded.')
        self.issues.append({'id': f'{code}:{self.path}:{line or self.getpos()[0]}:{len(self.issues) + 1}', 'rule': code,
                            'path': self.path, 'line': line or self.getpos()[0], 'domain': domain,
                            'title': title, 'status': 'suspected', 'severity': 'medium',
                            'evidence': 'Static HTML location; inspect source and rendered behavior.'})

    def handle_starttag(self, tag, attrs):
        attrs = {key: value or '' for key, value in attrs}
        if attrs.get('id'):
            if attrs['id'] in self.ids:
                self.issue('HTML-DUPLICATE-ID', 'ux', 'Duplicate HTML identifier')
            self.ids.add(attrs['id'])
        if tag == 'html':
            self.lang = bool(attrs.get('lang', '').strip())
        if tag == 'title':
            self.in_title += 1
        if tag == 'meta' and attrs.get('name', '').lower() == 'description':
            self.description = bool(attrs.get('content', '').strip())
        if tag == 'label':
            self.in_label += 1
            if attrs.get('for'):
                self.labels.add(attrs['for'])
        if tag == 'form':
            method = (attrs.get('method') or 'get').lower()
            self.forms.append(method if method in {'post', 'dialog'} else 'get')
        if tag in {'input', 'select', 'textarea'} and attrs.get('type', '').lower() not in {'hidden', 'submit', 'button', 'reset', 'image'}:
            named = bool(attrs.get('aria-label', '').strip() or attrs.get('aria-labelledby', '').strip() or self.in_label)
            self.inputs.append((attrs.get('id'), named, self.getpos()[0]))
            if tag == 'input' and attrs.get('type', '').lower() == 'password' and self.forms and self.forms[-1] == 'get':
                self.issue('HTML-PASSWORD-GET', 'security', 'Password input in a GET form')
                self.issues[-1]['severity'] = 'high'
        if tag == 'img':
            if 'alt' not in attrs:
                self.issue('HTML-ALT', 'ux', 'Image lacks an alt attribute')
            if not attrs.get('width') or not attrs.get('height'):
                self.issue('HTML-IMAGE-SIZE', 'performance', 'Image lacks explicit dimensions; verify layout stability')
        reference = attrs.get('href') if tag == 'a' else attrs.get('src') if tag in {'img', 'script'} else None
        if reference:
            self.links.append((reference, self.getpos()[0]))
            if reference.lower().startswith('javascript:'):
                self.issue('HTML-JAVASCRIPT-URL', 'security', 'Executable JavaScript URL requires review')

    def handle_endtag(self, tag):
        if tag == 'label':
            self.in_label = max(0, self.in_label - 1)
        if tag == 'title':
            self.in_title = max(0, self.in_title - 1)
        if tag == 'form' and self.forms:
            self.forms.pop()

    def handle_data(self, data):
        if self.in_title:
            self.title += data

    def finish(self, files):
        if not self.lang:
            self.issue('HTML-LANG', 'ux', 'Document language is missing', 1)
        if not self.title.strip():
            self.issue('HTML-TITLE', 'seo', 'Document title is missing', 1)
        if not self.description:
            self.issue('HTML-DESCRIPTION', 'seo', 'Meta description is missing', 1)
        for identifier, named, line in self.inputs:
            if not named and identifier not in self.labels:
                self.issue('HTML-LABEL', 'ux', 'Form control has no statically identified label', line)
        for reference, line in self.links:
            try:
                parts = urlsplit(reference)
            except ValueError:
                self.issue('HTML-URL-PARSE', 'seo', 'Link could not be statically interpreted', line)
                continue
            if parts.scheme or parts.netloc or not parts.path or parts.path.startswith('/'):
                continue
            # Extensionless routes and root-relative paths need the deployed router.
            destination = posixpath.normpath(posixpath.join(str(PurePosixPath(self.path).parent), unquote(parts.path)))
            if PurePosixPath(destination).suffix.lower() in {'.html', '.css', '.js', '.png', '.jpg', '.webp', '.avif', '.svg'} and destination not in files:
                self.issue('HTML-BROKEN-LOCAL-LINK', 'seo', 'Referenced local static file was not found', line)
        return self.issues


def inspect_pages(texts, assets):
    issues = []
    files = set(texts) | {item['path'] for item in assets}
    for path, text in texts.items():
        if PurePosixPath(path).suffix.lower() == '.html':
            page = Page(path)
            try:
                page.feed(text)
                page.close()
                issues.extend(page.finish(files))
            except (ValueError, AssertionError):
                issues.append({'id': 'HTML-PARSE:' + path, 'rule': 'HTML-PARSE', 'path': path, 'line': 1,
                               'domain': 'ux', 'title': 'HTML analysis incomplete', 'status': 'not_checked',
                               'severity': 'medium', 'evidence': 'HTML could not be analyzed.'})
    return issues
