from html.parser import HTMLParser
from pathlib import Path
import unittest

EXPECTED={'https://play.google.com/store/apps/details?id=org.amnezia.awg&hl=ru','https://apps.apple.com/app/id6478942365','https://github.com/amnezia-vpn/amnezia-client/releases/tag/5.0.3.0'}
class Parser(HTMLParser):
 def __init__(self):super().__init__();self.links=[]
 def handle_starttag(self,tag,attrs):
  attrs=dict(attrs)
  if tag=='a' and attrs.get('class')=='app-download':self.links.append(attrs)
class DownloadLinksTest(unittest.TestCase):
 def test_exact_links_and_external_safety(self):
  root=Path(__file__).resolve().parents[1]
  for section in ('portable-panel','reference/dashboard'):
   p=Parser();p.feed((root/section/'dashboard.html').read_text(encoding='utf-8'))
   self.assertEqual({x['href'] for x in p.links},EXPECTED)
   self.assertEqual(len(p.links),3)
   for link in p.links:self.assertEqual(link.get('target'),'_blank');self.assertEqual(set(link.get('rel','').split()),{'noopener','noreferrer'})
if __name__=='__main__':unittest.main()
