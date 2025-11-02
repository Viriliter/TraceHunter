"""
Unit tests for DetectionEngine and ProcessTree
"""
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from datetime import datetime
from backend.controller.detection_engine import DetectionEngine, ProcessTree, ProcessNode
from backend.core.message_broker import MessageBroker


class TestProcessTree:
    """Test ProcessTree data structure"""

    def test_add_process(self):
        """Test adding a process to the tree"""
        tree = ProcessTree()
        node = tree.add_process(pid=1234, ppid=100, name="test.exe", path="C:\\test.exe")

        assert node.pid == 1234
        assert node.ppid == 100
        assert node.name == "test.exe"
        assert node.path == "C:\\test.exe"
        assert tree.get_process(1234) == node

    def test_parent_child_relationship(self):
        """Test parent-child linking"""
        tree = ProcessTree()
        parent = tree.add_process(pid=100, ppid=None, name="parent.exe")
        child = tree.add_process(pid=200, ppid=100, name="child.exe")

        assert 200 in parent.children
        assert tree.get_parent(200) == parent
        assert child in tree.get_children(100)

    def test_orphaned_process(self):
        """Test handling of orphaned processes"""
        tree = ProcessTree()
        # Add child before parent (orphaned initially)
        child = tree.add_process(pid=200, ppid=100, name="child.exe")
        parent = tree.add_process(pid=100, ppid=None, name="parent.exe")

        # Should be linked now
        assert 200 in parent.children
        assert tree.get_parent(200) == parent

    def test_get_descendants(self):
        """Test getting all descendants"""
        tree = ProcessTree()
        parent = tree.add_process(pid=100, ppid=None, name="parent.exe")
        child1 = tree.add_process(pid=200, ppid=100, name="child1.exe")
        child2 = tree.add_process(pid=300, ppid=100, name="child2.exe")
        grandchild = tree.add_process(pid=400, ppid=200, name="grandchild.exe")

        descendants = tree.get_descendants(100)
        assert len(descendants) == 3
        assert child1 in descendants
        assert child2 in descendants
        assert grandchild in descendants

    def test_get_ancestors(self):
        """Test getting all ancestors"""
        tree = ProcessTree()
        root = tree.add_process(pid=100, ppid=None, name="root.exe")
        parent = tree.add_process(pid=200, ppid=100, name="parent.exe")
        child = tree.add_process(pid=300, ppid=200, name="child.exe")

        ancestors = tree.get_ancestors(300)
        assert len(ancestors) == 2
        assert parent == ancestors[0]
        assert root == ancestors[1]

    def test_remove_process(self):
        """Test removing a process"""
        tree = ProcessTree()
        parent = tree.add_process(pid=100, ppid=None, name="parent.exe")
        child = tree.add_process(pid=200, ppid=100, name="child.exe")

        tree.remove_process(200)
        assert tree.get_process(200) is None
        assert 200 not in parent.children


class TestProcessNode:
    """Test ProcessNode tracking"""

    def test_node_creation(self):
        """Test creating a process node"""
        node = ProcessNode(
            pid=1234,
            ppid=100,
            name="test.exe",
            path="C:\\test.exe",
            creation_time=datetime.now()
        )

        assert node.pid == 1234
        assert node.ppid == 100
        assert node.files_created == 0
        assert node.suspicion_score == 0.0
        assert node.threat_level == "Low"

    def test_activity_tracking(self):
        """Test tracking file operations"""
        node = ProcessNode(pid=1234, ppid=100, name="test.exe", path="C:\\test.exe", creation_time=datetime.now())

        # Simulate file operations
        node.files_created += 5
        node.files_deleted += 10
        node.high_entropy_files += 3
        node.suspicion_score += 25.0

        assert node.files_created == 5
        assert node.files_deleted == 10
        assert node.high_entropy_files == 3
        assert node.suspicion_score == 25.0


def test_detection_thresholds():
    """Test detection threshold configuration"""
    broker = MessageBroker(host="localhost", port=6379)
    engine = DetectionEngine(broker)

    # Check default thresholds
    assert engine.thresholds['file_operations_per_second'] == 50
    assert engine.thresholds['high_entropy_threshold'] == 7.0
    assert engine.thresholds['rapid_deletion_threshold'] == 20
    assert engine.thresholds['suspicion_score_alert_threshold'] == 70.0


if __name__ == "__main__":
    # Run simple synchronous tests
    print("Testing ProcessTree...")
    test_tree = TestProcessTree()
    test_tree.test_add_process()
    test_tree.test_parent_child_relationship()
    test_tree.test_orphaned_process()
    test_tree.test_get_descendants()
    test_tree.test_get_ancestors()
    test_tree.test_remove_process()
    print("✓ ProcessTree tests passed")

    print("\nTesting ProcessNode...")
    test_node = TestProcessNode()
    test_node.test_node_creation()
    test_node.test_activity_tracking()
    print("✓ ProcessNode tests passed")

    print("\nTesting DetectionEngine configuration...")
    test_detection_thresholds()
    print("✓ DetectionEngine configuration tests passed")

    print("\n✅ All tests passed!")
