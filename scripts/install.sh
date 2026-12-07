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
        printf '%s\n' 'Usage: install.sh [OWNER/REPO [BRANCH]]' >&2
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
    branch=${2:-main}
    destination=${SHERLOCK2_INSTALL_DIR:-"$HOME/.local/bin"}
    work=$(mktemp -d)
    staged=
    trap 'if [ -n "$staged" ] && [ -f "$staged" ]; then rm "$staged"; fi; rm -r "$work"' EXIT
    if [ -n "${SHERLOCK2_SOURCE_DIR:-}" ]; then
        source=$SHERLOCK2_SOURCE_DIR
        target=${CARGO_TARGET_DIR:-"$source/target"}
    else
        if ! command -v git >/dev/null 2>&1; then
            printf '%s\n' 'Install Git before running this installer.' >&2
            return 1
        fi
        source="$work/source"
        target="$work/target"
        git clone --quiet --depth 1 --branch "$branch" -- "https://github.com/$repository.git" "$source"
    fi
    cargo build --locked --release --manifest-path "$source/Cargo.toml" --target-dir "$target"
    mkdir -p "$destination"
    destination=$(cd "$destination" && pwd -P)
    staged=$(mktemp "$destination/.sherlock2.XXXXXX")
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
