#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROTO_DIR="${REPO_ROOT}/proto"
BUILD_DIR="${PROTO_DIR}/.build"
DESCRIPTOR_FILE="${BUILD_DIR}/descriptor.pb"

GO_PROTO_OUT="${REPO_ROOT}/gateway/pkg/tenonproto"
GO_POLICY_OUT="${REPO_ROOT}/gateway/internal/contract/method_policy.gen.go"
PANEL_PY_OUT="${REPO_ROOT}/src/gen/tenon_proto"
NODE_PY_OUT="${REPO_ROOT}/node/node_agent/gen/tenon_proto"

# 确保 Go 插件和 Python grpclib 插件在 PATH 中。
if command -v go >/dev/null 2>&1; then
  GOPATH_BIN="$(go env GOPATH)/bin"
  export PATH="${GOPATH_BIN}:${PATH}"
fi
PY_BIN_DIR="$(python3 -c 'import sys, pathlib; print(pathlib.Path(sys.executable).parent)')"
export PATH="${PY_BIN_DIR}:${PATH}"

for bin in protoc-gen-go protoc-gen-go-grpc protoc-gen-grpclib_python; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "ERROR: required codegen plugin not found in PATH: ${bin}" >&2
    exit 1
  fi
done

if python3 -c "import grpc_tools.protoc" >/dev/null 2>&1; then
  PROTOC_CMD=(python3 -m grpc_tools.protoc)
elif command -v protoc >/dev/null 2>&1; then
  PROTOC_CMD=(protoc)
else
  echo "ERROR: neither grpc_tools.protoc nor protoc is available" >&2
  exit 1
fi

PROTO_FILES=()
while IFS= read -r file; do
  PROTO_FILES+=("${file}")
done < <(find "${PROTO_DIR}/tenon" -name '*.proto' | sort)

if [[ ${#PROTO_FILES[@]} -eq 0 ]]; then
  echo "ERROR: no .proto files found under ${PROTO_DIR}/tenon" >&2
  exit 1
fi

rm -rf "${BUILD_DIR}" "${GO_PROTO_OUT}/tenon" "${PANEL_PY_OUT}/tenon" "${NODE_PY_OUT}/tenon"
mkdir -p "${BUILD_DIR}" "${GO_PROTO_OUT}" "${PANEL_PY_OUT}" "${NODE_PY_OUT}"
trap 'rm -rf "${BUILD_DIR}"' EXIT

echo "Compiling ${#PROTO_FILES[@]} proto files..."
"${PROTOC_CMD[@]}" \
  -I "${PROTO_DIR}" \
  --include_imports \
  --include_source_info \
  --descriptor_set_out="${DESCRIPTOR_FILE}" \
  --go_out="${GO_PROTO_OUT}" \
  --go_opt=module=tenon/gateway/pkg/tenonproto \
  --go-grpc_out="${GO_PROTO_OUT}" \
  --go-grpc_opt=module=tenon/gateway/pkg/tenonproto \
  --python_out="${PANEL_PY_OUT}" \
  --pyi_out="${PANEL_PY_OUT}" \
  --grpclib_python_out="${PANEL_PY_OUT}" \
  "${PROTO_FILES[@]}"

"${PROTOC_CMD[@]}" \
  -I "${PROTO_DIR}" \
  --python_out="${NODE_PY_OUT}" \
  --pyi_out="${NODE_PY_OUT}" \
  --grpclib_python_out="${NODE_PY_OUT}" \
  "${PROTO_FILES[@]}"

python3 "${REPO_ROOT}/scripts/gen_proto_artifacts.py" \
  --descriptor "${DESCRIPTOR_FILE}" \
  --go-policy-out "${GO_POLICY_OUT}" \
  --panel-py-root "${PANEL_PY_OUT}" \
  --node-py-root "${NODE_PY_OUT}"

if command -v gofmt >/dev/null 2>&1; then
  gofmt -w "${GO_PROTO_OUT}" "${GO_POLICY_OUT}"
fi

echo "Done: generated Go, Panel Python, and Node Python proto artifacts."
