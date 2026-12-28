# Runs as the builder of a derivation in place of its own arguments: sets up
# the environment that a build starts with and writes the variables and
# functions of the shell to the first output as JSON.
set -e
if [ -e "${NIX_ATTRS_SH_FILE-}" ]; then source "$NIX_ATTRS_SH_FILE"; fi
export IN_NIX_SHELL=impure
export dontAddDisableDepTrack=1
if [ -n "${stdenv-}" ]; then source "$stdenv/setup"; fi

# Both are taken before this script has variables and functions of its own.
# The bash of stdenv has no `compgen`.
_dumpVariables=$(declare -p)
_dumpFunctions=$(declare -F)
set +u

# The variables of the environment are visible in these functions, so that
# their own have a prefix.
_dumpString() {
    local _dumpText=$1 _dumpCode _dumpChar _dumpEscape
    _dumpText=${_dumpText//\\/\\\\}
    _dumpText=${_dumpText//\"/\\\"}
    _dumpText=${_dumpText//$'\n'/\\n}
    _dumpText=${_dumpText//$'\r'/\\r}
    _dumpText=${_dumpText//$'\t'/\\t}
    if [[ $_dumpText == *[[:cntrl:]]* ]]; then
        for ((_dumpCode = 1; _dumpCode < 32; _dumpCode++)); do
            printf -v _dumpEscape '\\u%04x' "$_dumpCode"
            printf -v _dumpChar '%b' "\\x${_dumpEscape: -2}"
            _dumpText=${_dumpText//"$_dumpChar"/"$_dumpEscape"}
        done
    fi
    printf '"%s"' "$_dumpText"
}

_dumpAll() {
    local _dumpLine _dumpName _dumpKind _dumpText _dumpSeparator _dumpInner _dumpItem
    printf '{"bashFunctions":{'
    _dumpSeparator=
    while read -r _dumpLine; do
        [[ $_dumpLine == 'declare -f '* ]] || continue
        _dumpName=${_dumpLine#declare -f }
        _dumpText=$(type "$_dumpName")
        _dumpText=${_dumpText#*\{}
        printf '%s' "$_dumpSeparator"
        _dumpString "$_dumpName"
        printf ':'
        _dumpString "${_dumpText%\}*}"
        _dumpSeparator=,
    done <<< "$_dumpFunctions"
    printf '},"variables":{'
    _dumpSeparator=
    while read -r _dumpLine; do
        [[ $_dumpLine =~ ^declare\ (-[^ ])\ ([^=]*) ]] || continue
        _dumpKind=${BASH_REMATCH[1]}
        _dumpName=${BASH_REMATCH[2]}
        case $_dumpName in
            # What bash sets itself, and what differs from moment to moment.
            BASH_* | COMP_* | _ | DIRSTACK | EUID | FUNCNAME | HISTCMD | HOSTNAME | GROUPS) continue ;;
            PIPESTATUS | PWD | RANDOM | SHLVL | SECONDS | EPOCHREALTIME | EPOCHSECONDS) continue ;;
        esac
        case $_dumpKind in -x | -- | -a | -A) ;; *) continue ;; esac
        printf '%s' "$_dumpSeparator"
        _dumpString "$_dumpName"
        _dumpSeparator=,
        _dumpInner=
        case $_dumpKind in
            -x)
                printf ':{"type":"exported","value":'
                _dumpString "${!_dumpName}"
                ;;
            --)
                printf ':{"type":"var","value":'
                _dumpString "${!_dumpName}"
                ;;
            -a)
                printf ':{"type":"array","value":['
                _dumpText="${_dumpName}[@]"
                for _dumpItem in "${!_dumpText}"; do
                    printf '%s' "$_dumpInner"
                    _dumpString "$_dumpItem"
                    _dumpInner=,
                done
                printf ']'
                ;;
            -A)
                printf ':{"type":"associative","value":{'
                local -n _dumpMap=$_dumpName
                for _dumpItem in "${!_dumpMap[@]}"; do
                    printf '%s' "$_dumpInner"
                    _dumpString "$_dumpItem"
                    printf ':'
                    _dumpString "${_dumpMap[$_dumpItem]}"
                    _dumpInner=,
                done
                unset -n _dumpMap
                printf '}'
                ;;
        esac
        printf '}'
    done <<< "$_dumpVariables"
    printf '}'
    if [ -e "$NIX_ATTRS_SH_FILE" ]; then
        printf ',"structuredAttrs":{".attrs.sh":'
        _dumpString "$(< "$NIX_ATTRS_SH_FILE")"
        printf ',".attrs.json":'
        _dumpString "$(< "$NIX_ATTRS_JSON_FILE")"
        printf '}'
    fi
    printf '}\n'
}

# With structured attributes the outputs are a map from names to paths,
# otherwise a list of the variables that have the paths.
_dumpPaths=()
if [ -e "$NIX_ATTRS_SH_FILE" ]; then
    _dumpPaths=("${outputs[@]}")
else
    for _dumpName in ${outputs:-out}; do _dumpPaths+=("${!_dumpName}"); done
fi
for _dumpPath in "${_dumpPaths[@]:1}"; do : > "$_dumpPath"; done
_dumpAll > "${_dumpPaths[0]}"
