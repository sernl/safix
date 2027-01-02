#!/usr/bin/env bash
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
export SCHEDULE_DIR=$work/scheduled
if [[ $platform == darwin ]]; then
    export MACHINE_IDENTITY=$runtime/machine.txt
else
    export MACHINE_IDENTITY=/root/machine.txt
fi
remote age-keygen -o "$MACHINE_IDENTITY" 2>/dev/null
remote age-keygen -y "$MACHINE_IDENTITY" >"$work/web.pub"
build_generation() {
    PROJECT=$PWD "$nix" build --impure --file "$source_dir/rotation-generation.nix" --out-link "$work/$1"
}
activate() {
    local generation
    generation=$(readlink "$work/$1")
    echo "Activate $1"
    if [[ $platform == darwin ]]; then
        sudo "$generation/activate"
    else
        remote "$generation/bin/switch-to-configuration" test
    fi
}
check_schedule() {
    if [[ $platform == darwin ]]; then
        (
            cd "$work"
            cp "$source_dir/rotation-pair.sh" .
            bash "$source_dir/rotation-operator.sh" "$work"
        )
    else
        remote install -m 644 /dev/stdin /home/alice/rotation-pair.sh <"$source_dir/rotation-pair.sh"
        remote sudo -u alice -H env SAFIX_HOST_CI=disposable bash -se -- /home/alice <"$source_dir/rotation-operator.sh"
    fi
}
