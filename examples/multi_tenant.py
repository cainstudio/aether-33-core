"""Multi-tenant isolation demo."""
from aether33 import Aether33Engine, Aether33Config

eng = Aether33Engine(Aether33Config(db_path="mt.db", signing_key_path="mt.key"))
eng.write_memory("tenant-a", text="alpha secret project")
eng.write_memory("tenant-b", text="beta secret project")

print("tenant-a sees alpha:", len(eng.search("tenant-a", query="alpha")["hits"]))
print("tenant-a sees beta:", len(eng.search("tenant-a", query="beta")["hits"]))
print("tenant-b sees beta:", len(eng.search("tenant-b", query="beta")["hits"]))
print("tenant-b sees alpha:", len(eng.search("tenant-b", query="alpha")["hits"]))
