import unittest
from audit import audit

def row(name,kind,value):
    return dict(name=name,type=kind,value=value)

class Tests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(audit([row("web.example","A","192.0.2.1"),row("alias.example","CNAME","web.example.")]),[])
    def test_wrong_family(self):
        self.assertIn("invalid AAAA",audit([row("web.example","AAAA","192.0.2.1")])[0])
    def test_duplicate(self):
        self.assertIn("duplicate",audit([row("WEB.example.","A","192.0.2.1"),row("web.example","A","192.0.2.1")])[0])
    def test_conflict(self):
        self.assertIn("conflicting",audit([row("a.example","A","192.0.2.1"),row("a.example","CNAME","b.example")])[0])
    def test_cycle(self):
        self.assertEqual(audit([row("a.example","CNAME","b.example"),row("b.example","CNAME","a.example")]),["alias cycle: a.example, b.example"])
    def test_bad_owner(self):
        self.assertIn("invalid owner",audit([row("-bad.example","A","192.0.2.1")])[0])
