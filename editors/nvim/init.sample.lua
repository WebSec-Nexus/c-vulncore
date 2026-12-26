-- Sample Neovim 0.8+ native LSP integration for c-vulncore
-- Add this block to your init.lua or ftplugin/c.lua / ftplugin/cpp.lua

vim.api.nvim_create_autocmd("FileType", {
  pattern = { "c", "cpp" },
  callback = function(args)
    vim.lsp.start({
      name = "c-vulncore-lsp",
      cmd = { "node", vim.fn.expand("/path/to/c-vulncore/bin/c-vulncore.mjs"), "lsp" },
      root_dir = vim.fs.root(args.buf, { "compile_commands.json", "CMakeLists.txt", "vcpkg.json", ".git" }) or vim.fn.getcwd(),
      settings = {},
    })
  end,
})

-- Keybindings for quickfix and documentation hover
vim.keymap.set('n', 'K', vim.lsp.buf.hover, { desc = 'Security Audit Hover' })
vim.keymap.set('n', '<leader>ca', vim.lsp.buf.code_action, { desc = 'Apply c-vulncore QuickFix' })
