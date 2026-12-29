# Source from Bash. Call zteplus_build_flags full or zteplus_build_flags lite
# before running go build "${zteplus_gcflags[@]}" with normal release options.
zteplus_build_flags() {
  local pkg
  local -a packages=()
  case "$1" in
    full) packages=(zteplus/internal/{app,server,rpkghost,stocktune,stockweb,rpkg,mcp}) ;;
    lite) ;;
    *) return 2 ;;
  esac
  packages+=(reflect fmt encoding/asn1 net/url crypto/x509)
  if [[ "$1" == lite ]]; then packages+=(crypto/tls); fi
  zteplus_gcflags=()
  for pkg in "${packages[@]}"; do
    zteplus_gcflags+=("-gcflags=$pkg=-l")
  done
}
