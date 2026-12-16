module gseer.dev/gseer-dataset

go 1.25.0

// Toolchain pin (security remediation 2026-12-14): matches GSEER Core —
// Go 1.27.5 fixes the std-library advisories GO-2026-7052/7051/7049/7038.
toolchain go1.27.5

require github.com/BurntSushi/toml v1.6.0
