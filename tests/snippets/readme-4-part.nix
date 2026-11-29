# README.md, nix block 4, written by tests/page_check.py (just snippets)
{
services.seqnix.classifier = {
  provider = "gemini";                          # or "jev"
  keyFile = "~/.config/seqnix/classifier.key";  # holds the API key, chmod 600
};
}
