#!/bin/sh
if sh -s -- "$@" <<'SHERLOCK2_BUILD'
set -eu

append_once() {
    profile=$1
    entry=$2
    if [ -f "$profile" ] && grep -Fqx -- "$entry" "$profile"; then
        return
    fi
    mkdir -p "$(dirname "$profile")"
    printf '\n%s\n' "$entry" >> "$profile"
}

configure_path() {
    quoted=$(printf '%s' "$destination" | sed "s/'/'\\\\''/g")
    entry="case \":\$PATH:\" in *':$quoted:'*) ;; *) export PATH='$quoted'\${PATH:+:\$PATH} ;; esac # sherlock2"
    login_shell=${SHELL:-sh}
    case "${login_shell##*/}" in
        zsh) append_once "${ZDOTDIR:-$HOME}/.zshrc" "$entry" ;;
        bash)
            append_once "$HOME/.bashrc" "$entry"
            if [ -f "$HOME/.bash_profile" ]; then
                append_once "$HOME/.bash_profile" "$entry"
            elif [ -f "$HOME/.bash_login" ]; then
                append_once "$HOME/.bash_login" "$entry"
            else
                append_once "$HOME/.profile" "$entry"
            fi
            ;;
        fish)
            "$login_shell" --no-config -c 'fish_add_path --universal -- $argv[1]; contains -- $argv[1] $fish_user_paths $PATH' "$destination"
            ;;
        *) append_once "$HOME/.profile" "$entry" ;;
    esac
}

install_sherlock2() {
    if [ "$#" -gt 2 ]; then
        printf '%s\n' 'Usage: install.sh [OWNER/REPO [REF]]' >&2
        return 2
    fi
    case "$(uname -s)" in
        Darwin|Linux) ;;
        *) printf '%s\n' 'On Windows, install with Cargo. See the README.' >&2; return 2 ;;
    esac
    if ! command -v cargo >/dev/null 2>&1; then
        printf '%s\n' 'Install Rust and Cargo from https://rustup.rs/ first.' >&2
        return 1
    fi

    repository=${1:-StasonJatham/sherlock2}
    ref=${2:-main}
    destination=${SHERLOCK2_INSTALL_DIR:-"$HOME/.local/bin"}
    work=$(mktemp -d)
    staged=
    trap 'if [ -n "$staged" ] && [ -f "$staged" ]; then rm "$staged"; fi; rm -r "$work"' EXIT
    if [ -n "${SHERLOCK2_SOURCE_DIR:-}" ]; then
        manifest="$SHERLOCK2_SOURCE_DIR/Cargo.toml"
        target="${CARGO_TARGET_DIR:-$SHERLOCK2_SOURCE_DIR/target}"
    else
        mkdir "$work/source"
        curl -fsSL "https://github.com/$repository/archive/$ref.tar.gz" -o "$work/source.tar.gz"
        tar -xzf "$work/source.tar.gz" -C "$work/source"
        set -- "$work"/source/*/Cargo.toml
        if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
            printf '%s\n' 'The GitHub archive did not contain a single Rust project.' >&2
            return 1
        fi
        manifest=$1
        target="$work/target"
    fi
    cargo build --locked --release --manifest-path "$manifest" --target-dir "$target"
    mkdir -p "$destination"
    destination=$(cd "$destination" && pwd -P)
    staged=$(mktemp "$destination/.crt-sh.XXXXXX")
    install -m 755 "$target/release/sherlock2" "$staged"
    mv -f "$staged" "$destination/sherlock2"
    configure_path
    printf 'Installed %s\n' "$destination/sherlock2"
}

install_sherlock2 "$@"
SHERLOCK2_BUILD
then
    if sherlock2_bin=$(cd "${SHERLOCK2_INSTALL_DIR:-$HOME/.local/bin}" && pwd -P); then
        case ":${PATH:-}:" in
            *":$sherlock2_bin:"*) ;;
            *) export PATH="$sherlock2_bin${PATH:+:$PATH}" ;;
        esac
        unset sherlock2_bin
    else
        false
    fi
else
    (exit "$?")
fi
