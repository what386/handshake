build_dir := "build"
build_type := "Release"

build:
    cmake -S . -B {{quote(build_dir)}} -DCMAKE_BUILD_TYPE={{quote(build_type)}}
    cmake --build {{quote(build_dir)}} --parallel

run: build
    exec {{quote(build_dir / "handshake")}}

install: build
    cmake --install {{quote(build_dir)}}

verify:
    scripts/ci/verify.sh debug

lint:
    scripts/ci/lint.sh

verify-release: verify
    scripts/ci/verify.sh release

prepare version:
    scripts/release/prepare.sh {{quote(version)}}

promote:
    scripts/release/promote.sh

publish version:
    scripts/release/publish.sh {{quote(version)}}
    git switch dev
    printf 'ready' > .release-state

resync:
    scripts/release/resync.sh
