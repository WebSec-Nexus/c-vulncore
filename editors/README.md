# Editor Integration Guide: c-vulncore LSP (Language Server Protocol)

`c-vulncore` includes a zero-dependency Language Server Protocol (LSP 3.17) daemon that provides real-time in-editor security diagnostics, rich markdown vulnerability documentation on hover, and automated QuickFix refactorings.

---

## 1. Starting the LSP Server via CLI

The LSP server communicates over standard input/output (`stdio`):

```bash
node bin/c-vulncore.mjs lsp
```

---

## 2. Editor Configurations

### 2.1. Visual Studio Code

You can run `c-vulncore` with any generic Language Server extension (e.g., Generic LSP Client or custom extension).

See sample settings in [settings.sample.json](vscode/settings.sample.json):

```json
{
  "c-vulncore.lsp.enable": true,
  "c-vulncore.lsp.command": "node",
  "c-vulncore.lsp.args": ["path/to/c-vulncore/bin/c-vulncore.mjs", "lsp"],
  "c-vulncore.lsp.filetypes": ["c", "cpp"]
}
```

### 2.2. Neovim (0.8+)

Neovim provides native LSP client support without external plugins. Add the following to your `init.lua` (see [init.sample.lua](nvim/init.sample.lua)):

```lua
vim.api.nvim_create_autocmd("FileType", {
  pattern = { "c", "cpp" },
  callback = function(args)
    vim.lsp.start({
      name = "c-vulncore-lsp",
      cmd = { "node", vim.fn.expand("/path/to/c-vulncore/bin/c-vulncore.mjs"), "lsp" },
      root_dir = vim.fs.root(args.buf, { "compile_commands.json", "CMakeLists.txt", "vcpkg.json", ".git" }) or vim.fn.getcwd(),
    })
  end,
})

-- Hover documentation & QuickFix shortcuts
vim.keymap.set('n', 'K', vim.lsp.buf.hover, { desc = 'Security Audit Hover' })
vim.keymap.set('n', '<leader>ca', vim.lsp.buf.code_action, { desc = 'Apply c-vulncore QuickFix' })
```

### 2.3. Helix Editor

Add to `~/.config/helix/languages.toml`:

```toml
[[language]]
name = "c"
language-servers = [ "clangd", "c-vulncore" ]

[[language]]
name = "cpp"
language-servers = [ "clangd", "c-vulncore" ]

[language-server.c-vulncore]
command = "node"
args = [ "/path/to/c-vulncore/bin/c-vulncore.mjs", "lsp" ]
```

---

## 3. Supported LSP Features

- **`textDocument/publishDiagnostics`**: Live in-editor error and warning squiggles indicating Buffer Overflow, UAF, Double Free, Format Strings, Kernel sleep in atomic, and eBPF bounds violations.
- **`textDocument/hover`**: Comprehensive Markdown documentation displaying CWE definitions, CVSS 3.1 base score, OWASP 2026 category, and side-by-side vulnerable vs safe code patterns.
- **`textDocument/codeAction`**: One-click automated QuickFix refactorings (e.g., auto-substituting `sprintf` with `snprintf`, nullifying freed pointers, adding NULL check guards).
