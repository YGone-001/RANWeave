import os
import shutil
import subprocess
import tempfile
import unittest


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
GATE_CMAKE = os.path.join(REPO_ROOT, "cmake", "ArchitectureGate.cmake")


def run_gate_cmake(body: str) -> subprocess.CompletedProcess:
    cmake_exe = shutil.which("cmake")
    if cmake_exe is None:
        raise unittest.SkipTest("cmake is not available on PATH")

    with tempfile.TemporaryDirectory(prefix="ur_gate_test_") as tmp:
        src = os.path.join(tmp, "src")
        bld = os.path.join(tmp, "bld")
        os.makedirs(src, exist_ok=True)
        cmakelists = (
            "cmake_minimum_required(VERSION 3.17)\n"
            "project(gate_test LANGUAGES NONE)\n"
            f'include("{GATE_CMAKE.replace(os.sep, "/")}")\n'
            + body
            + "\n"
        )
        with open(os.path.join(src, "CMakeLists.txt"), "w", encoding="utf-8") as f:
            f.write(cmakelists)
        return subprocess.run(
            [cmake_exe, "-S", src, "-B", bld],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )


class ArchitectureGateTests(unittest.TestCase):
    def test_allows_clean_graph_and_absent_root(self):
        proc = run_gate_cmake(
            """
            add_library(shared_base INTERFACE)
            add_library(node_a INTERFACE)
            add_library(forbidden_b INTERFACE)
            target_link_libraries(node_a INTERFACE shared_base)
            ranweave_require_no_target_dependency(node_a forbidden_b)
            ranweave_require_no_target_dependency(disabled_optional_root forbidden_b)
            """
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_refuses_direct_forbidden_dependency(self):
        proc = run_gate_cmake(
            """
            add_library(node_a INTERFACE)
            add_library(forbidden_b INTERFACE)
            target_link_libraries(node_a INTERFACE forbidden_b)
            ranweave_require_no_target_dependency(node_a forbidden_b)
            """
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Architecture violation: 'node_a' must not depend on 'forbidden_b'", proc.stderr)

    def test_refuses_transitive_dependency_through_interface_library(self):
        proc = run_gate_cmake(
            """
            add_library(node_a INTERFACE)
            add_library(iface_mid INTERFACE)
            add_library(forbidden_b INTERFACE)
            target_link_libraries(iface_mid INTERFACE forbidden_b)
            target_link_libraries(node_a INTERFACE iface_mid)
            ranweave_require_no_target_dependency(node_a forbidden_b)
            """
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Architecture violation: 'node_a' must not depend on 'forbidden_b'", proc.stderr)

    def test_refuses_link_only_and_conditional_generator_expressions(self):
        proc = run_gate_cmake(
            """
            add_library(node_a INTERFACE)
            add_library(mid INTERFACE)
            add_library(forbidden_b INTERFACE)
            target_link_libraries(mid INTERFACE $<LINK_ONLY:forbidden_b>)
            target_link_libraries(node_a INTERFACE $<$<CONFIG:Release>:mid>)
            ranweave_require_no_target_dependency(node_a forbidden_b)
            """
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Architecture violation: 'node_a' must not depend on 'forbidden_b'", proc.stderr)

    def test_refuses_alias_targets_on_either_side(self):
        proc = run_gate_cmake(
            """
            add_library(real_root INTERFACE)
            add_library(alias_root ALIAS real_root)
            add_library(real_forbidden INTERFACE)
            add_library(alias_forbidden ALIAS real_forbidden)
            target_link_libraries(real_root INTERFACE alias_forbidden)
            ranweave_require_no_target_dependency(alias_root real_forbidden)
            """
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Architecture violation: 'alias_root' must not depend on 'real_forbidden'", proc.stderr)

    def test_refuses_imported_target_transitive_dependency(self):
        proc = run_gate_cmake(
            """
            add_library(node_a INTERFACE)
            add_library(imp_mid UNKNOWN IMPORTED)
            add_library(forbidden_b INTERFACE)
            set_target_properties(imp_mid PROPERTIES INTERFACE_LINK_LIBRARIES "forbidden_b")
            target_link_libraries(node_a INTERFACE imp_mid)
            ranweave_require_no_target_dependency(node_a forbidden_b)
            """
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Architecture violation: 'node_a' must not depend on 'forbidden_b'", proc.stderr)

    def test_handles_target_name_and_build_interface_wrappers(self):
        proc = run_gate_cmake(
            """
            add_library(node_a INTERFACE)
            add_library(forbidden_b INTERFACE)
            target_link_libraries(node_a INTERFACE $<BUILD_INTERFACE:$<TARGET_NAME:forbidden_b>>)
            ranweave_require_no_target_dependency(node_a forbidden_b)
            """
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Architecture violation: 'node_a' must not depend on 'forbidden_b'", proc.stderr)


if __name__ == "__main__":
    unittest.main()
