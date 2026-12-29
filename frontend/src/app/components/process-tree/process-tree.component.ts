import { Component, OnInit, OnDestroy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';
import { interval, Subscription } from 'rxjs';

interface ProcessNode {
  pid: number;
  ppid: number | null;
  name: string;
  path: string | null;
  creation_time: string;
  is_active: boolean;
  dismissed?: boolean; // flagged by backend when PID or path is dismissed
  children: number[];
  statistics: {
    files_created: number;
    files_deleted: number;
    files_modified: number;
    high_entropy_files: number;
    total_bytes_written: number;
  };
  threat_assessment: {
    suspicion_score: number;
    threat_level: string;
    matched_rules: any[];
  };
  process_details: {
    command_line: string | null;
    is_signed: boolean | null; // null: not checked yet
    integrity_level: string | null;
    user: string | null;
  };
  behavioral_flags: {
    has_shadow_copy_deletion: boolean;
    has_ransom_note_created: boolean;
    has_elevated_privileges: boolean;
  };
}

interface ProcessTreeData {
  metadata: {
    total_processes: number;
    orphaned_processes: number;
    timestamp: string;
  };
  statistics: {
    total_processes: number;
    root_processes: number;
    orphaned_processes: number;
    threat_distribution: {
      Low: number;
      Medium: number;
      High: number;
      Critical: number;
    };
  };
  processes: { [pid: string]: ProcessNode };
  orphaned_pids: number[];
}

interface TreeNode {
  process: ProcessNode;
  level: number;
  isLast: boolean;
  prefix: string;
  expanded: boolean;
}

@Component({
  selector: 'app-process-tree',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './process-tree.component.html',
  styleUrls: ['./process-tree.component.scss']
})
export class ProcessTreeComponent implements OnInit, OnDestroy {
  processTreeData: ProcessTreeData | null = null;
  flattenedTree: TreeNode[] = [];
  loading = false;
  error: string | null = null;
  autoRefresh = false;
  private refreshSubscription?: Subscription;

  // Filter options
  showInactive = true;
  showSystemHelpers = true;
  minThreatLevel: string = 'Low';
  searchQuery = '';

  // Cache for search results
  private matchingPids = new Set<string>();
  private pidsToShow = new Set<string>();
  private severityMatchingPids = new Set<string>();
  private severityPidsToShow = new Set<string>();

  constructor(private http: HttpClient) {}

  ngOnInit() {
    this.loadProcessTree();
  }

  ngOnDestroy() {
    this.stopAutoRefresh();
  }

  loadProcessTree() {
    this.loading = true;
    this.error = null;
    
    // Clear existing tree to prevent stale data display
    this.flattenedTree = [];
    this.processTreeData = null;

    this.http.get<ProcessTreeData>('/api/process-tree').subscribe({
      next: (data) => {
        this.processTreeData = data;
        this.buildFlattenedTree();
        this.loading = false;
      },
      error: (err) => {
        this.error = 'Failed to load process tree';
        this.loading = false;
        console.error('Error loading process tree:', err);
      }
    });
  }

  buildFlattenedTree() {
    if (!this.processTreeData) return;

    // Pre-calculate which processes should be shown based on search
    this.calculateSearchMatches();
    // Pre-calculate which processes should be shown based on severity
    this.calculateSeverityMatches();

    this.flattenedTree = [];
    const processes = this.processTreeData.processes;
    const visited = new Set<string>();

    // Find root processes
    const rootPids: string[] = [];
    for (const [pid, process] of Object.entries(processes)) {
      if (!process.ppid || !processes[process.ppid.toString()]) {
        rootPids.push(pid);
      }
    }

    // Sort root processes by PID
    rootPids.sort((a, b) => parseInt(a) - parseInt(b));

    // Build tree recursively
    for (let i = 0; i < rootPids.length; i++) {
      const isLast = i === rootPids.length - 1;
      this.buildTreeRecursive(rootPids[i], 0, isLast, '', visited);
    }
  }

  private calculateSearchMatches() {
    this.matchingPids.clear();
    this.pidsToShow.clear();
    this.severityMatchingPids.clear();
    this.severityPidsToShow.clear();

    if (!this.processTreeData || !this.searchQuery || this.searchQuery.trim().length === 0) {
      return;
    }

    const query = this.searchQuery.toLowerCase().trim();
    const processes = this.processTreeData.processes;

    // Find all processes that match the search query
    for (const [pid, process] of Object.entries(processes)) {
      const matches = (
        process.name.toLowerCase().includes(query) ||
        process.pid.toString().includes(query) ||
        (process.path && process.path.toLowerCase().includes(query)) ||
        (process.process_details.command_line &&
         process.process_details.command_line.toLowerCase().includes(query))
      );

      if (matches) {
        this.matchingPids.add(pid);
      }
    }

    // For each matching process, include all its ancestors and descendants
    for (const pid of this.matchingPids) {
      this.pidsToShow.add(pid);
      this.addAncestors(pid);
      this.addDescendants(pid);
    }
  }

  private calculateSeverityMatches() {
    this.severityMatchingPids.clear();
    this.severityPidsToShow.clear();

    if (!this.processTreeData || this.minThreatLevel === 'Low') {
      // If minimum threat level is 'Low', all processes meet the criteria
      return;
    }

    const threatLevels = ['Low', 'Medium', 'High', 'Critical'];
    const minLevel = threatLevels.indexOf(this.minThreatLevel);
    const processes = this.processTreeData.processes;

    // Find all processes that meet the minimum threat level
    for (const [pid, process] of Object.entries(processes)) {
      const processLevel = threatLevels.indexOf(process.threat_assessment.threat_level);
      if (processLevel >= minLevel) {
        this.severityMatchingPids.add(pid);
      }
    }

    // For each matching process, include all its ancestors and descendants
    for (const pid of this.severityMatchingPids) {
      this.severityPidsToShow.add(pid);
      this.addSeverityAncestors(pid);
      this.addSeverityDescendants(pid);
    }
  }

  private addAncestors(pid: string) {
    if (!this.processTreeData) return;

    const process = this.processTreeData.processes[pid];
    if (!process || !process.ppid) return;

    const parentPid = process.ppid.toString();
    if (this.processTreeData.processes[parentPid]) {
      this.pidsToShow.add(parentPid);
      this.addAncestors(parentPid);
    }
  }

  private addDescendants(pid: string) {
    if (!this.processTreeData) return;

    const process = this.processTreeData.processes[pid];
    if (!process) return;

    for (const childPid of process.children) {
      const childPidStr = childPid.toString();
      if (this.processTreeData.processes[childPidStr]) {
        this.pidsToShow.add(childPidStr);
        this.addDescendants(childPidStr);
      }
    }
  }

  private addSeverityAncestors(pid: string) {
    if (!this.processTreeData) return;

    const process = this.processTreeData.processes[pid];
    if (!process || !process.ppid) return;

    const parentPid = process.ppid.toString();
    if (this.processTreeData.processes[parentPid]) {
      this.severityPidsToShow.add(parentPid);
      this.addSeverityAncestors(parentPid);
    }
  }

  private addSeverityDescendants(pid: string) {
    if (!this.processTreeData) return;

    const process = this.processTreeData.processes[pid];
    if (!process) return;

    for (const childPid of process.children) {
      const childPidStr = childPid.toString();
      if (this.processTreeData.processes[childPidStr]) {
        this.severityPidsToShow.add(childPidStr);
        this.addSeverityDescendants(childPidStr);
      }
    }
  }

  private buildTreeRecursive(
    pid: string,
    level: number,
    isLast: boolean,
    parentPrefix: string,
    visited: Set<string>
  ) {
    if (visited.has(pid) || !this.processTreeData) return;
    visited.add(pid);

    const process = this.processTreeData.processes[pid];
    if (!process) return;

    // Apply filters
    if (!this.shouldShowProcess(process)) return;

    this.flattenedTree.push({
      process,
      level,
      isLast,
      prefix: parentPrefix,
      expanded: false
    });

    // Get and sort children
    const children = process.children
      .filter(childPid => this.processTreeData!.processes[childPid.toString()])
      .sort((a, b) => a - b);

    const childPrefix = parentPrefix + (isLast ? '    ' : '│   ');

    for (let i = 0; i < children.length; i++) {
      const isLastChild = i === children.length - 1;
      this.buildTreeRecursive(
        children[i].toString(),
        level + 1,
        isLastChild,
        childPrefix,
        visited
      );
    }
  }

  private shouldShowProcess(process: ProcessNode): boolean {
    // Filter inactive processes
    if (!this.showInactive && !process.is_active) return false;

    // Filter system helpers
    if (!this.showSystemHelpers) {
      const systemHelpers = ['conhost.exe', 'openconsole.exe', 'csrss.exe'];
      if (systemHelpers.includes(process.name.toLowerCase())) return false;
    }

    // Filter by threat level - if severity filter is active (not 'Low'),
    // only show processes in severityPidsToShow set
    if (this.minThreatLevel !== 'Low' && this.severityPidsToShow.size > 0) {
      if (!this.severityPidsToShow.has(process.pid.toString())) return false;
    }

    // Search filter - if search is active, only show processes in pidsToShow set
    if (this.searchQuery && this.searchQuery.trim().length > 0) {
      return this.pidsToShow.has(process.pid.toString());
    }

    // If no search query or all filters passed, show the process
    return true;
  }

  getThreatClass(level: string): string {
    switch (level.toLowerCase()) {
      case 'critical': return 'threat-critical';
      case 'high': return 'threat-high';
      case 'medium': return 'threat-medium';
      default: return 'threat-low';
    }
  }

  toggleAutoRefresh() {
    this.autoRefresh = !this.autoRefresh;
    if (this.autoRefresh) {
      this.startAutoRefresh();
    } else {
      this.stopAutoRefresh();
    }
  }

  private startAutoRefresh() {
    // Refresh every 5 seconds
    this.refreshSubscription = interval(5000).subscribe(() => {
      this.loadProcessTree();
    });
  }

  private stopAutoRefresh() {
    if (this.refreshSubscription) {
      this.refreshSubscription.unsubscribe();
    }
  }

  onFilterChange() {
    this.buildFlattenedTree();
  }

  exportJson() {
    if (!this.processTreeData) return;

    const dataStr = JSON.stringify(this.processTreeData, null, 2);
    const dataBlob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(dataBlob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `process-tree-${new Date().toISOString().replace(/[:.]/g, '-')}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  formatDate(dateStr: string): string {
    return new Date(dateStr).toLocaleString();
  }

  formatBytes(bytes: number): string {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  toggleNodeExpansion(node: TreeNode): void {
    node.expanded = !node.expanded;
  }
}
