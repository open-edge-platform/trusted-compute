#!/bin/bash

#
# Copyright (C) 2025 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause
#

# Downloads the Debian source packages for every installed binary package whose
# copyright file matches COPYLEFT_LICENSE_REGEX and bundles them into a tarball.

set -euo pipefail

OUT_DIR="${OUT_DIR:-/out}"
TARBALL_NAME="${TARBALL_NAME:-debian-third-party-src.tar.gz}"
COPYLEFT_LICENSE_REGEX="${COPYLEFT_LICENSE_REGEX:-GPL|MPL|CDDL|EPL|EUPL|CeCILL|OSL}"

WORK_DIR="$(mktemp -d)"

# The slim image only ships "Types: deb"; apt-get source needs deb-src entries
sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources
apt-get update

declare -A sources=()
while IFS=$'\t' read -r pkg src src_ver; do
    copyright="/usr/share/doc/${pkg}/copyright"
    if [[ ! -r "${copyright}" ]]; then
        echo "WARNING: No copyright file for ${pkg}; skipping"
        continue
    fi
    if grep -qiE "${COPYLEFT_LICENSE_REGEX}" "${copyright}"; then
        sources["${src}=${src_ver}"]+="${pkg} "
    fi
done < <(dpkg-query -W -f='${Package}\t${source:Package}\t${source:Version}\n')

download_snapshot_source() {
    local source_spec="$1"
    local destination="$2"
    local source_name="${source_spec%%=*}"
    local source_version="${source_spec#*=}"
    local encoded_version="${source_version//+/%2B}"
    local response snapshot_dir hash file dsc_hash="" dsc_file=""
    local dsc_source dsc_version filename target
    local -a hashes=()
    declare -A filenames=()

    if ! response="$(curl -fsSL --retry 3 \
        "https://snapshot.debian.org/mr/package/${source_name}/${encoded_version}/srcfiles")"; then
        echo "ERROR: Snapshot has no source metadata for ${source_spec}" >&2
        return 1
    fi

    mapfile -t hashes < <(printf '%s' "${response}" | \
        grep -oE '"hash"[[:space:]]*:[[:space:]]*"[[:xdigit:]]+"' | \
        sed -E 's/.*"([[:xdigit:]]+)"/\1/')
    if [[ ${#hashes[@]} -eq 0 ]]; then
        echo "ERROR: Snapshot returned no source files for ${source_spec}" >&2
        return 1
    fi

    snapshot_dir="$(mktemp -d "${destination}/.snapshot.XXXXXX")"
    for hash in "${hashes[@]}"; do
        file="${snapshot_dir}/${hash}"
        if ! curl -fsSL --retry 3 "https://snapshot.debian.org/file/${hash}" -o "${file}"; then
            echo "ERROR: Failed to download Snapshot file ${hash} for ${source_spec}" >&2
            rm -rf "${snapshot_dir}"
            return 1
        fi
        if grep -q '^Format: ' "${file}"; then
            dsc_hash="${hash}"
            dsc_file="${file}"
        fi
    done

    if [[ -z "${dsc_file}" ]]; then
        echo "ERROR: Snapshot returned no .dsc file for ${source_spec}" >&2
        rm -rf "${snapshot_dir}"
        return 1
    fi

    dsc_source="$(awk '$1 == "Source:" { print $2; exit }' "${dsc_file}")"
    dsc_version="$(awk '$1 == "Version:" { print $2; exit }' "${dsc_file}")"
    if [[ "${dsc_source}" != "${source_name}" || "${dsc_version}" != "${source_version}" ]]; then
        echo "ERROR: Snapshot .dsc identity mismatch for ${source_spec}" >&2
        rm -rf "${snapshot_dir}"
        return 1
    fi

    while read -r hash _ filename; do
        [[ -n "${hash}" && -n "${filename}" ]] && filenames["${hash}"]="${filename}"
    done < <(awk '
        /^Checksums-Sha1:/ { in_section = 1; next }
        in_section && !/^[[:space:]]/ { exit }
        in_section && NF == 3 { print $1, $2, $3 }
    ' "${dsc_file}")

    for hash in "${hashes[@]}"; do
        if [[ "${hash}" == "${dsc_hash}" ]]; then
            filename="${source_name}_${source_version#*:}.dsc"
        else
            filename="${filenames[${hash}]:-}"
            if [[ -z "${filename}" || "${filename}" != "$(basename "${filename}")" ]]; then
                echo "ERROR: Snapshot file ${hash} is not listed in the .dsc for ${source_spec}" >&2
                rm -rf "${snapshot_dir}"
                return 1
            fi
        fi
        target="${destination}/${filename}"
        if ! cp -- "${snapshot_dir}/${hash}" "${target}"; then
            echo "ERROR: Failed to stage Snapshot file ${filename} for ${source_spec}" >&2
            rm -rf "${snapshot_dir}"
            return 1
        fi
    done

    rm -rf "${snapshot_dir}"
}

for source_spec in $(printf '%s\n' "${!sources[@]}" | sort); do
    echo "INFO: Downloading source for ${source_spec} (binaries: ${sources[${source_spec}]})"
    download_dir="$(mktemp -d "${WORK_DIR}/.source.XXXXXX")"
    if (cd "${download_dir}" && apt-get source --download-only -y "${source_spec}"); then
        mv "${download_dir}"/* "${WORK_DIR}/"
    else
        rm -f "${download_dir}"/*
        if ! download_snapshot_source "${source_spec}" "${download_dir}"; then
            echo "ERROR: Failed to download source package ${source_spec}" >&2
            rm -rf "${download_dir}"
            exit 1
        fi
        mv "${download_dir}"/* "${WORK_DIR}/"
    fi
    rmdir "${download_dir}"
    printf '%s\t%s\n' "${source_spec}" "${sources[${source_spec}]}" >> "${WORK_DIR}/MANIFEST.txt"
done

mkdir -p "${OUT_DIR}"
tar -czf "${OUT_DIR}/${TARBALL_NAME}" -C "${WORK_DIR}" .
echo "INFO: Wrote ${OUT_DIR}/${TARBALL_NAME} with ${#sources[@]} source packages"
