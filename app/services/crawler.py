"""Bounded, same-origin passive URL inventory crawler.

Only performs GET requests. It never submits forms, follows redirects, or leaves
configured path scope. The page budget is a hard upper bound per assessment.
"""
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urldefrag, urlunparse
from app.services.scope import path_in_scope

SKIP_SUFFIXES={'.7z','.avi','.css','.csv','.doc','.docx','.gif','.gz','.ico','.jpeg','.jpg','.js','.map','.mp3','.mp4','.pdf','.png','.ppt','.pptx','.rar','.svg','.tar','.webm','.webp','.woff','.woff2','.xls','.xlsx','.zip'}

class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.links=[]; self.title_parts=[]; self.in_title=False
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag.lower()=='a' and attrs.get('href'): self.links.append(attrs['href'])
        if tag.lower()=='title': self.in_title=True
    def handle_endtag(self,tag):
        if tag.lower()=='title': self.in_title=False
    def handle_data(self,data):
        if self.in_title: self.title_parts.append(data)

def _origin(url):
    p=urlparse(url); port=p.port or (443 if p.scheme=='https' else 80)
    return p.scheme.lower(),(p.hostname or '').lower().rstrip('.'),port

def _normalize(url):
    url,_=urldefrag(url); p=urlparse(url)
    return urlunparse((p.scheme.lower(),p.netloc.lower(),p.path or '/', '', p.query, ''))

def _allowed(url, base_origin, scope, excluded):
    p=urlparse(url)
    if p.scheme not in ('http','https') or _origin(url)!=base_origin: return False
    if not path_in_scope(p.path or '/',scope,excluded): return False
    lower=(p.path or '').lower()
    if any(lower.endswith(ext) for ext in SKIP_SUFFIXES): return False
    return True

async def crawl_inventory(client, base_url, root_response, scope='/', excluded='', max_pages=20):
    """Return observed page metadata and discovered in-scope links."""
    base_origin=_origin(base_url); start=_normalize(base_url.rstrip('/')+'/')
    queue=deque([start]); queued={start}; visited=set(); inventory=[]
    while queue and len(inventory)<max(1,int(max_pages)):
        url=queue.popleft()
        if url in visited or not _allowed(url,base_origin,scope,excluded): continue
        visited.add(url)
        try:
            response=root_response if url==start else await client.get(url)
        except Exception as exc:
            inventory.append({'url':url,'status':'request_error','detail':type(exc).__name__}); continue
        content_type=response.headers.get('content-type','')
        record={'url':str(response.url),'status':response.status_code,'content_type':content_type[:120],'title':'','_body_excerpt':response.text[:500000] if 'text/html' in content_type.lower() else ''}
        inventory.append(record)
        if response.status_code!=200 or 'text/html' not in content_type.lower(): continue
        parser=LinkParser()
        try: parser.feed(response.text[:500000])
        except Exception: continue
        record['title']=' '.join(' '.join(parser.title_parts).split())[:200]
        for href in parser.links:
            candidate=_normalize(urljoin(str(response.url),href.strip()))
            if candidate not in queued and _allowed(candidate,base_origin,scope,excluded):
                queued.add(candidate); queue.append(candidate)
                if len(queued)>=max(1,int(max_pages))*5: break
    return inventory
