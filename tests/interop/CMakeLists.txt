# quic-interop-runner endpoint binaries (feature/quic_interop_runner_plan.md
# §1.2). Interop harness executables, not library surface: public <fiber/...>
# headers only, fiber_lib link only, cold-path std::string is fine
# (InteropCommon.h). Gated behind FIBER_BUILD_QUIC_INTEROP because normal
# builds never need them.

include_guard()

set(FIBER_INTEROP_COMMON_SOURCES InteropCommon.cpp)

fiber_add_runtime_executable(fiber_quic_interop_server
    SOURCES InteropServer.cpp ${FIBER_INTEROP_COMMON_SOURCES}
    IDE_FOLDER "tests/interop")

fiber_add_runtime_executable(fiber_quic_interop_client
    SOURCES InteropClient.cpp ${FIBER_INTEROP_COMMON_SOURCES}
    IDE_FOLDER "tests/interop")
