# The fixtures of the NixOS VM test (vm-test.nix): the scenarios' own world
# (tests/test_scenarios.py, Env), written into $out with the time they were
# made, so the test runs at that time whenever it runs.
import importlib.util
import os
import shutil
import sys

scenarios, out = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location("scenarios", scenarios)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
e = mod.Env()
shutil.copytree(e.fx, os.path.join(out, "fx"))
shutil.copy(os.path.join(e.root, "inventory.txt"), os.path.join(out, "inventory.txt"))
# For the units' EnvironmentFile and the shell: read at run time, never
# while Nix evaluates (the host check forbids import from derivation).
env = {
    "SEQNIX_TEST_FIXTURES": os.path.join(out, "fx"),
    "SEQNIX_TEST_INVENTORY": os.path.join(out, "inventory.txt"),
    "SEQNIX_TEST_KERNEL": "6.18.59",
    "SEQNIX_TEST_NOW": mod.stamp(0),
}
with open(os.path.join(out, "env"), "w") as f:
    f.write("".join(f"{k}={v}\n" for k, v in env.items()))
