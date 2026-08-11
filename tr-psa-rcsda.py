#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import argparse
import glob
import hashlib
import http.server
import json
import math
import os
import random
import socketserver
import time

# Try importing graph libraries
try:
    import igraph as ig

    IGRAPH_AVAILABLE = True
except ImportError:
    print("[-] Warning: 'igraph' not found. TR-PSA cannot partition the graph, "
          "so the report will show the raw provenance graph only.")
    IGRAPH_AVAILABLE = False

# ============================================================================
# 1. Frontend Template (Bidirectional Context Isolation)
# ============================================================================
HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8"><title>Automatic Points-of-Interest Discovery in Provenance Graphs</title>
    <script src="https://cdn.staticfile.org/vis-network/9.1.2/dist/vis-network.min.js"></script>
    <style type="text/css">
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #121212; color: #e0e0e0; margin: 0; overflow: hidden; display: flex; height: 100vh; }
        #sidebar-left { width: 300px; background: #1e1e1e; border-right: 1px solid #333; display: flex; flex-direction: column; z-index: 20; box-shadow: 4px 0 15px rgba(0,0,0,0.5); }
        .sidebar-header { padding: 15px; background: #252526; border-bottom: 1px solid #333; }
        .view-selector { width: 100%; padding: 8px; background: #121212; color: #fff; border: 1px solid #444; border-radius: 4px; outline: none; font-family: monospace; font-size: 12px; cursor: pointer; }
        .info-box { padding: 15px; font-size: 12px; color: #888; border-bottom: 1px solid #333; }
        #main-area { flex: 1; position: relative; background: #121212; }
        #mynetwork { width: 100%; height: 100%; }
        .controls { position: absolute; top: 15px; right: 20px; z-index: 10; display: flex; gap: 10px; }
        .btn { background: #2d2d30; border: 1px solid #444; color: #ccc; padding: 6px 12px; cursor: pointer; border-radius: 4px; font-size: 12px; font-weight: 600; transition: all 0.2s; }
        .btn:hover { background: #3e3e42; color: #fff; border-color: #61dafb; }
        .btn-active { background: #0e639c; border-color: #1177bb; color: white; }

        /* LEGEND STYLES */
        .legend { position: absolute; bottom: 20px; right: 20px; background: rgba(30, 30, 30, 0.9); padding: 12px; border-radius: 6px; border: 1px solid #444; pointer-events: none; display: flex; flex-direction: column; gap: 8px; backdrop-filter: blur(4px); box-shadow: 0 4px 10px rgba(0,0,0,0.5); }
        .l-item { display: flex; align-items: center; font-size: 11px; color: #ccc; }
        .shape { display: inline-block; margin-right: 10px; vertical-align: middle; }

        .shape.proc { width: 10px; height: 10px; border-radius: 50%; background: #3498db; }
        .shape.file { width: 10px; height: 10px; border-radius: 2px; background: #f1c40f; }
        .shape.net  { width: 8px; height: 8px; transform: rotate(45deg); background: #2ecc71; }
        .shape.c2   { width: 12px; height: 12px; transform: rotate(45deg); background: #ff0000; border: 2px solid #fff; }

        .shape.line-solid { width: 25px; height: 3px; background: #00d2d3; }
        .shape.line-attack { width: 25px; height: 3px; background: #9b59b6; } 

        /* Threat Lines */
        .shape.line-memfd  { width: 25px; height: 0; border-bottom: 2px dashed #e67e22; } 
        .shape.line-ptrace { width: 25px; height: 0; border-bottom: 2px dashed #e74c3c; } 
        .shape.line-mmap   { width: 25px; height: 3px; background: #e74c3c; }
        .shape.line-priv   { width: 25px; height: 3px; background: #f39c12; }

        #detail-panel { position: fixed; top: 0; right: -450px; width: 450px; height: 100vh; background: #1e1e1e; border-left: 1px solid #444; transition: right 0.3s cubic-bezier(0.16, 1, 0.3, 1); z-index: 30; display: flex; flex-direction: column; }
        #detail-panel.open { right: 0; }
        .detail-content { flex: 1; overflow-y: auto; padding: 25px; }
        .close-btn { position: absolute; top: 15px; right: 20px; cursor: pointer; color: #666; font-size: 24px; }
        h2 { color: #61dafb; border-bottom: 1px solid #444; padding-bottom: 10px; margin-top: 0; word-break: break-all; }
        .field-label { font-size: 10px; color: #666; margin-top: 12px; font-weight: bold; text-transform: uppercase; letter-spacing: 0.5px; }
        .field-value { font-family: 'Consolas', monospace; font-size: 12px; color: #d4d4d4; background: #121212; padding: 8px; border: 1px solid #333; border-radius: 4px; word-break: break-all; margin-top: 4px; white-space: pre-wrap; }
        .poi-box { background: rgba(155, 89, 182, 0.15); border: 1px solid #9b59b6; padding: 10px; margin-bottom: 15px; border-radius: 4px; }

        .file-list { list-style-type: none; padding: 0; margin: 0; }
        .file-list li { padding: 4px 0; border-bottom: 1px solid #333; color: #ccc; }
        .file-list li:last-child { border-bottom: none; }

        /* Filter Indicator */
        #filter-indicator { position: absolute; top: 60px; right: 20px; background: rgba(155, 89, 182, 0.2); border: 1px solid #9b59b6; color: #fff; padding: 8px 12px; border-radius: 4px; font-size: 12px; pointer-events: none; display: none; backdrop-filter: blur(4px); }
    </style>
</head>
<body>

<div id="sidebar-left">
    <div class="sidebar-header">
        <div style="font-size:14px; font-weight:bold; color:#61dafb; margin-bottom:10px;">TR-PSA &amp; R-CSDA &mdash; POI discovery</div>
        <select id="view-selector" class="view-selector" onchange="switchView()"></select>
    </div>
    <div class="info-box">
        <div><strong>TR-PSA:</strong> edge partition into benign backbone / residual graph</div>
        <div style="margin-top:5px"><strong>R-CSDA:</strong> reverse semantic traceback inside the residual graph</div>
    </div>
    <div class="info-box" id="verdict-box"></div>
    <div class="info-box" style="color:#61dafb">Click a node to isolate its context. Click empty space to reset.</div>
</div>

<div id="main-area">
    <div class="controls">
        <button class="btn" onclick="fitGraph()">🔍 Fit Graph</button>
        <button class="btn" id="btn-physics" onclick="togglePhysics()">▶️ Resume Physics</button>
    </div>
    <div id="filter-indicator">⚠️ FULL CONTEXT ISOLATION ACTIVE</div>
    <div id="mynetwork"></div>

    <div class="legend">
        <div class="l-item"><div class="shape c2"></div><strong>Seed anchor (red border)</strong></div>
        <div class="l-item"><div class="shape line-attack"></div><strong>Attack lineage to root cause</strong></div>
        <div class="l-item"><div class="shape line-solid"></div><strong>Benign backbone (suppressed, not deleted)</strong></div>
        <div style="margin: 5px 0; border-top: 1px solid #444;"></div>
        <div class="l-item"><div class="shape proc"></div>Process</div>
        <div class="l-item"><div class="shape file"></div>File / folded directory</div>
        <div class="l-item"><div class="shape net"></div>Network endpoint</div>
        <div style="margin: 5px 0; border-top: 1px solid #444;"></div>
        <div class="l-item"><div class="shape line-memfd"></div>memfd execution</div>
        <div class="l-item"><div class="shape line-ptrace"></div>ptrace injection</div>
        <div class="l-item"><div class="shape line-mmap"></div>RWX allocation</div>
        <div class="l-item"><div class="shape line-priv"></div>Privilege transition</div>
    </div>
</div>

<div id="detail-panel">
    <div class="close-btn" onclick="closeDetail()">×</div>
    <div class="detail-content" id="detail-content"></div>
</div>

<script type="text/javascript">
    var snapshots = __SNAPSHOTS_JSON__;
    var network = null;
    var nodesDataSet = new vis.DataSet([]);
    var edgesDataSet = new vis.DataSet([]);
    var physicsEnabled = false;
    var isFiltered = false; 

    var selector = document.getElementById('view-selector');
    var keys = Object.keys(snapshots).sort();

    if (keys.length === 0) {
        selector.innerHTML = "<option>No Data Available</option>";
    } else {
        keys.forEach(key => {
            var opt = document.createElement("option");
            opt.value = key;
            opt.textContent = "• " + key;
            selector.appendChild(opt);
        });
        loadView(keys[0]);
    }

    function switchView() { loadView(document.getElementById('view-selector').value); }

    // The window label is deliberately trivial and identical for every
    // configuration: y_hat = 1 iff at least one path cleared the admission
    // floor and survived Smart-K. No separate alerting threshold is layered
    // on top, so alert volume is reported next to it rather than folded in.
    function renderVerdict(meta) {
        var box = document.getElementById('verdict-box');
        var alerted = meta.y_hat === 1;
        var html = '<div style="color:' + (alerted ? '#e74c3c' : '#2ecc71') + '; font-weight:bold">'
                 + (alerted ? 'Window flagged' : 'No alert raised') + '</div>';
        if (meta.reason) html += '<div style="margin-top:4px">' + esc(meta.reason) + '</div>';
        if (meta.poi_subgraphs !== undefined)
            html += '<div style="margin-top:4px">POI subgraphs presented: ' + esc(meta.poi_subgraphs) + '</div>';
        if (meta.anchors_total !== undefined)
            html += '<div>Anchors in residual graph: ' + esc(meta.anchors_total) + '</div>';
        if (meta.anchors_per_class) {
            var parts = [];
            for (var c in meta.anchors_per_class) parts.push(esc(c) + ' ' + esc(meta.anchors_per_class[c]));
            if (parts.length) html += '<div>' + parts.join(' &middot; ') + '</div>';
        }
        if (meta.anchor_config) html += '<div style="margin-top:4px">Seeding: ' + esc(meta.anchor_config) + '</div>';
        box.innerHTML = html;
    }

    function loadView(key) {
        var data = snapshots[key];
        if (!data) return;

        nodesDataSet.clear(); 
        edgesDataSet.clear();
        nodesDataSet.add(data.nodes);
        edgesDataSet.add(data.edges);

        isFiltered = false;
        document.getElementById('filter-indicator').style.display = 'none';
        renderVerdict(data.meta || {});

        var container = document.getElementById('mynetwork');
        var options = {
            nodes: { 
                font: { color: '#e0e0e0', size: 14, face: 'Segoe UI' }, 
                borderWidth: 2,
                shapeProperties: { interpolation: false } 
            },
            // ==========================================
            // Frontend fix: use enabled: true together with roundness: 0.0.
            // This keeps edges between nodes straight while still rendering
            // self-loop circles correctly.
            // ==========================================
            edges: { 
                arrows: 'to', 
                smooth: {
                    enabled: true,
                    type: 'continuous',
                    roundness: 0.0
                }
            },
            physics: { 
                enabled: false,
                solver: 'forceAtlas2Based', 
                forceAtlas2Based: { gravitationalConstant: -50, springLength: 100, avoidOverlap: 0.5 },
                stabilization: { iterations: 100 }
            },
            interaction: { hover: true, navigationButtons: false, hideEdgesOnDrag: true }
        };

        if (network) network.destroy();
        network = new vis.Network(container, { nodes: nodesDataSet, edges: edgesDataSet }, options);

        network.on("click", function (params) {
            if (params.nodes.length > 0) {
                var nodeId = params.nodes[0];
                var node = nodesDataSet.get(nodeId);
                showDetail(node);
                isolateContextVis(nodeId);
            } else if (params.edges.length > 0) {
                var edgeId = params.edges[0];
                var edge = edgesDataSet.get(edgeId);
                if (edge.extra) showEdgeDetail(edge);
                else { closeDetail(); resetVis(); }
            } else {
                closeDetail();
                resetVis();
            }
        });
        physicsEnabled = false;
        updatePhysicsBtn();
    }

    // --- Bidirectional Context Isolation ---
    function isolateContextVis(rootId) {
        var allEdges = edgesDataSet.get();
        var parentMap = {}; 
        var childMap = {};  

        allEdges.forEach(e => {
            if(!parentMap[e.to]) parentMap[e.to] = [];
            parentMap[e.to].push(e.from);
            if(!childMap[e.from]) childMap[e.from] = [];
            childMap[e.from].push(e.to);
        });

        var keep = new Set([rootId]);

        // 1. Ancestors
        var stack = [rootId];
        while(stack.length > 0){
            var curr = stack.pop();
            var parents = parentMap[curr] || [];
            parents.forEach(p => {
                if(!keep.has(p)){
                    keep.add(p);
                    stack.push(p);
                }
            });
        }

        // 2. Descendants
        stack = [rootId];
        while(stack.length > 0){
            var curr = stack.pop();
            var children = childMap[curr] || [];
            children.forEach(c => {
                if(!keep.has(c)){
                    keep.add(c);
                    stack.push(c);
                }
            });
        }

        // 3. Filter
        var nodeUpdates = nodesDataSet.getIds().map(id => ({
            id: id, 
            hidden: !keep.has(id),
            opacity: keep.has(id) ? 1.0 : 0.05
        }));
        nodesDataSet.update(nodeUpdates);

        var edgeUpdates = allEdges.map(e => ({
            id: e.id, 
            hidden: !(keep.has(e.from) && keep.has(e.to)) 
        }));
        edgesDataSet.update(edgeUpdates);

        isFiltered = true;
        document.getElementById('filter-indicator').style.display = 'block';
    }

    function resetVis() {
        if(!isFiltered) return;
        var nodeUpdates = nodesDataSet.getIds().map(id => ({id: id, hidden: false, opacity: 1.0}));
        nodesDataSet.update(nodeUpdates);
        var edgeUpdates = edgesDataSet.getIds().map(id => ({id: id, hidden: false}));
        edgesDataSet.update(edgeUpdates);
        isFiltered = false;
        document.getElementById('filter-indicator').style.display = 'none';
    }

    function fitGraph() { if(network) network.fit({animation: {duration: 500, easingFunction: 'easeInOutQuad'}}); }

    function togglePhysics() {
        if(!network) return;
        physicsEnabled = !physicsEnabled;
        network.setOptions({ physics: { enabled: physicsEnabled } });
        updatePhysicsBtn();
    }

    function updatePhysicsBtn() {
        var btn = document.getElementById('btn-physics');
        if(physicsEnabled) {
            btn.innerText = "⏸️ Pause Physics";
            btn.classList.remove('btn-active');
        } else {
            btn.innerText = "▶️ Resume Physics";
            btn.classList.add('btn-active');
        }
    }

    // Node labels, command lines and file paths come from the monitored host.
    // Anything interpolated into innerHTML has to be escaped, or a crafted
    // command line becomes markup in the analyst's browser.
    function esc(v) {
        if (v === null || v === undefined) return '';
        return String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;')
                        .replace(/>/g, '&gt;').replace(/"/g, '&quot;')
                        .replace(/'/g, '&#39;');
    }

    function showEdgeDetail(edge) {
        var html = '<h2>Operation Detail</h2>';
        var extra = edge.extra || {};
        var color = (typeof edge.color === 'object') ? edge.color.color : edge.color;
        html += '<div class="field-label">ACTION</div>';
        html += '<div class="field-value" style="color:' + esc(color) + '">' + esc(edge.label).replace("\\n", " ") + '</div>';
        for (var key in extra) {
            html += '<div class="field-label">' + esc(key.toUpperCase()) + '</div>';
            html += '<div class="field-value">' + esc(extra[key]) + '</div>';
        }
        document.getElementById('detail-content').innerHTML = html;
        document.getElementById('detail-panel').classList.add('open');
    }

    function showDetail(node) {
        var html = '<h2>' + esc(node.label.split("\\n")[0]) + '</h2>';
        var extra = node.extra || {};

        if (extra.poi_type) {
             html += '<div class="poi-box">';
             html += '<strong style="color:#9b59b6">' + esc(extra.poi_type) + '</strong>';
             if (extra.anchor_meaning) html += '<div style="margin-top:5px">' + esc(extra.anchor_meaning) + '</div>';
             if (extra.path_score !== undefined) html += '<div style="margin-top:5px"><strong>Lineage score:</strong> ' + esc(extra.path_score) + '</div>';
             if (extra.structural_mass !== undefined) html += '<div><strong>Structural mass M(v):</strong> ' + esc(extra.structural_mass) + '</div>';
             html += '</div>';
        }

        if (extra.cmd) {
            html += '<div class="field-label">Command Line</div>';
            html += '<div class="field-value" style="color:#61dafb">' + esc(extra.cmd) + '</div>';
        }

        if (extra.file_list && Array.isArray(extra.file_list)) {
            html += '<div class="field-label">Aggregated files (' + esc(extra.file_list.length) + ')</div>';
            html += '<div class="field-value" style="max-height:200px; overflow-y:auto;">';
            html += '<ul class="file-list">';
            extra.file_list.forEach(function(f) {
                html += '<li>' + esc(f) + '</li>';
            });
            html += '</ul></div>';
        }

        for (var key in extra) {
            if (['poi_score', 'structural_mass', 'cmd', 'label', 'poi_type', 'path_score', 'file_list', 'anchor_meaning'].indexOf(key) === -1) {
                html += '<div class="field-label">' + esc(key.toUpperCase()) + '</div>';
                html += '<div class="field-value">' + esc(extra[key]) + '</div>';
            }
        }
        document.getElementById('detail-content').innerHTML = html;
        document.getElementById('detail-panel').classList.add('open');
    }
    function closeDetail() { document.getElementById('detail-panel').classList.remove('open'); }
</script>
</body>
</html>
"""


# ============================================================================
# 2. Tunable parameters
#    Every tunable is listed here and nowhere else, so behaviour can be
#    changed in one place instead of hunting through the pipeline.
# ============================================================================
PARAMS = {
    # Backbone partition
    'alpha': 0.5,  # PageRank weight in the structural mass M(v)
    'beta': 0.5,  # Betweenness weight in M(v)
    'k_pivots': 256,  # Betweenness pivot samples: O(k|E|) instead of O(|V||E|)
    'tau': 70,  # The backbone is the top tau% of edges by weight

    # Reverse semantic traceback
    'omega': 0.3,  # Weight on the semantic distance term of a hop
    'lambda_risk': 5.0,  # Bonus for a node carrying a high-risk invariant
    'd_max': 8,  # Maximum hops walked backward from an anchor
    'theta_valid': 1.5,  # A path must score above this to be reported
    'gamma': 0.6,  # Keep a lineage only if it scores above gamma * the best
    'eta': 0.4,  # Stop at a relative score drop larger than this
    'n_hash': 64,  # MinHash permutations

    # Anchor seeding
    'delta_drop_days': 7,  # Longest gap allowed between a write and its execution

    # The depth bound limits how far a walk goes, not how much work it does,
    # so expansions are capped separately: once per seed, and once for the
    # whole window, because the per-seed cap alone lets cost grow with the
    # number of anchors.
    'max_expansions': 50000,  # per-anchor cap; the seed is abandoned on reaching it
    'max_expansions_window': 400000,  # budget for all seeds in one window
}

# Invariants that earn the risk bonus. Privilege transition and file deletion
# are deliberately absent: a privilege transition seeds its own anchor class
# instead of inflating a path score.
R_HIGH = {"<<RWX_MEM>>", "<<INJECT>>", "<<MEMFD>>"}

# Paths under package-manager control. A staged payload must sit outside them,
# otherwise every apt or dnf run becomes an anchor.
PKG_MANAGED_PREFIXES = (
    "/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/opt/rh/",
    "/var/lib/dpkg/", "/var/lib/rpm/", "/var/cache/apt/", "/var/cache/dnf/",
    "/nix/store/", "/snap/",
)

ANCHOR_CLASS_LABEL = {
    'A_net': 'Residual network sink',
    'A_inv': 'Kernel invariant (RWX / ptrace / memfd)',
    'A_priv': 'Privilege boundary crossing',
    'A_drop': 'Write-then-execute',
}


def stable_hash(text):
    """Deterministic 64-bit hash.

    The built-in hash() is salted per interpreter run (PYTHONHASHSEED), which
    makes node ids and MinHash signatures differ between runs of the same
    input. Everything downstream of this file assumes reproducibility.
    """
    return int(hashlib.blake2b(str(text).encode('utf-8'), digest_size=8).hexdigest(), 16)


# ============================================================================
# 3. Backbone partition
# ============================================================================
class TRPSA_Engine:
    """Splits the EDGE set of a provenance graph into a routine backbone and
    a residual graph, so that the search that follows runs over a small
    fraction of the window instead of all of it.

    Each node gets a structural mass M(v) fusing PageRank (how much of the
    graph flows to it) and Betweenness (how much routes through it). Each edge
    is weighted W(u,v) = M(u) + M(v), and the heaviest tau% of edges become the
    backbone.

    Two properties the implementation has to preserve:

      1. No node is ever pruned. Every vertex remains reachable in the residual
         graph; only edges are assigned to one side or the other. A busy hub
         therefore contributes its routine edges to the backbone and its
         unusual edges to the residual graph.
      2. The edge weight is ADDITIVE, not multiplicative. An interaction
         between a hub and a rare node inherits an intermediate weight and
         falls below the cut, while hub-to-hub interactions do not. Under a
         product, any edge touching a low-mass node collapses toward zero, so
         every interaction of every rare process lands in the residual graph
         and the partition stops partitioning.
    """

    def __init__(self, nodes, edges, params=None):
        self.p = dict(PARAMS)
        if params:
            self.p.update(params)
        self.nodes = nodes
        self.edges = edges
        self.id_map = {n['id']: i for i, n in enumerate(nodes)}
        self.rev_map = {i: n['id'] for i, n in enumerate(nodes)}

        self.g = ig.Graph(directed=True)
        self.g.add_vertices(len(nodes))

        # Every edge whose endpoints are both known, kept in input order.
        # This is the list that gets partitioned.
        self.edge_refs = [e for e in edges
                          if e['from'] in self.id_map and e['to'] in self.id_map]

        # The centrality graph is built over UNIQUE, LOOP-FREE vertex pairs,
        # which is deliberately not the same as the edge list.
        #
        # Self-loops are excluded because this representation uses them to
        # record properties of a single process: an RWX allocation, execution
        # from an anonymous memory file, a setuid call. They are not
        # interactions, and igraph counts a self-loop toward the node's own
        # rank -- one loop roughly quadruples the PageRank of a leaf. Leaving
        # them in inflates the structural mass of precisely the processes worth
        # looking at, lifting their real edges above the cut and into the
        # backbone, where the traceback can no longer reach them.
        #
        # Parallel pairs are collapsed because a process that opens, writes and
        # executes the same file produces three edges between the same two
        # entities. Counting each separately makes the mass track how many
        # kinds of operation touched a pair rather than how the graph is
        # shaped.
        seen = set()
        ig_edges = []
        for e in self.edge_refs:
            u, v = self.id_map[e['from']], self.id_map[e['to']]
            if u == v or (u, v) in seen:
                continue
            seen.add((u, v))
            ig_edges.append((u, v))
        self.g.add_edges(ig_edges)

    # ------------------------------------------------------------------
    @staticmethod
    def _normalize(values):
        """Scale a centrality vector to [0,1] by its maximum in this window.

        This puts PageRank and Betweenness on one scale so that alpha and beta
        control a real trade-off, while preserving the RATIO between values.
        The ratio is the whole signal: a daemon a hundred processes route
        through has a betweenness two orders of magnitude above a one-off
        script, and a service contacted continuously has a PageRank tens of
        times that of a single outbound connection.

        Rank/percentile normalization is the obvious alternative and it is
        wrong here. In a provenance graph the large majority of vertices are
        file and socket leaves whose betweenness is exactly zero, so they form
        one enormous tie at the bottom; anything at all above that block lands
        near the 99th percentile, and a one-off curl becomes indistinguishable
        from the daemon that spawned four hundred children. On a test window
        with that shape, ranking left none of the intrusion's edges in the
        residual graph, against most of them under this scaling.
        """
        mx = max(values) if values else 0.0
        if mx <= 0:
            return [0.0] * len(values)
        return [v / mx for v in values]

    def _betweenness_pivot(self):
        """Betweenness by pivot sampling with k = 256 source vertices.

        Exact Brandes is O(|V||E|) and would dominate every other cost in the
        pipeline: on a 10k-node graph the exact computation takes tens of
        seconds against a fraction of one for the rest of the pass. Sampling
        costs O(k|E|) and preserves the ranking closely enough that the
        partition is unchanged in practice.
        """
        n = self.g.vcount()
        k = int(self.p['k_pivots'])
        if n <= k:
            # Sampling more pivots than vertices is just the exact computation.
            return self.g.betweenness(directed=True)
        rng = random.Random(42)  # fixed seed: the partition must be reproducible
        pivots = rng.sample(range(n), k)
        try:
            return self.g.betweenness(directed=True, sources=pivots)
        except TypeError:
            # Older python-igraph without source-restricted betweenness.
            print("        [TR-PSA] Warning: igraph lacks 'sources='; "
                  "falling back to a cutoff approximation.")
            return self.g.betweenness(directed=True, cutoff=self.p['d_max'])

    # ------------------------------------------------------------------
    def partition(self):
        """Return (node_mass, backbone_edges, residual_edges).

        Stages: centralities -> M(v) -> W(u,v) -> sort and cut.
        Complexity O(k|E| + |E| log|E|); the centrality pass, not the sort,
        dominates.
        """
        empty = ({}, [], list(self.edge_refs))
        if len(self.nodes) < 2:
            return empty

        try:
            pr = self.g.pagerank()
            cb = self._betweenness_pivot()
        except Exception as exc:
            print(f"        [TR-PSA] Centrality pass failed ({exc}); "
                  f"no partition, every edge stays in G_res.")
            return empty

        pr_n = self._normalize(pr)
        cb_n = self._normalize(cb)

        a, b = self.p['alpha'], self.p['beta']
        node_mass = {}
        for idx, node_id in self.rev_map.items():
            # A node extreme in either centrality alone still reaches high
            # mass; the fusion only reduces the ranking errors each metric
            # makes on its own.
            #   M(v) = sqrt(alpha * PR(v)^2 + beta * CB(v)^2)
            node_mass[node_id] = math.sqrt(a * (pr_n[idx] ** 2) + b * (cb_n[idx] ** 2))

        if not self.edge_refs:
            return node_mass, [], []

        # Self-loops are excluded from the cut. An RWX allocation or a memfd
        # execution is a property of one process that this graph encodes as a
        # self-edge for display; it is not an interaction between two
        # entities, and doubling a node's own mass says nothing about it.
        # Leaving them in does active harm: a high-mass process always scores
        # 2*M(u) near the top, so its own RWX edge is swept into the backbone,
        # and including them skews the rank cut. They stay in the graph for the
        # analyst; they simply do not participate in the partition, and the
        # traceback ignores them anyway since they carry no ancestry.
        loops = [e for e in self.edge_refs if e['from'] == e['to']]
        real = [e for e in self.edge_refs if e['from'] != e['to']]
        for e in loops:
            e.setdefault('extra', {})
            e['extra']['partition'] = 'self-loop'
            e['extra']['W'] = None

        if not real:
            return node_mass, [], []
        self.edge_refs = real

        # W(u,v) = M(u) + M(v), O(1) per edge.
        weights = [node_mass.get(e['from'], 0.0) + node_mass.get(e['to'], 0.0)
                   for e in self.edge_refs]

        # The backbone is the top tau% of edges by weight. The cut is taken by
        # RANK rather than by comparing every weight against a threshold value,
        # because provenance graphs are full of exactly-tied weights: hundreds
        # of processes touching the same shared library or contacting the same
        # service produce identical W. A pure value comparison lets one large
        # tie group sitting on the cut point sweep entirely to one side, and in
        # the worst case the residual graph comes back empty and the traceback
        # silently never starts.
        #
        # Having cut by rank, the boundary tie group is then absorbed whole, so
        # that two identical interactions are never split across the partition
        # -- otherwise half the routine connections to a service land in the
        # residual graph purely by sort order, and each one becomes an anchor.
        # If absorbing the group would empty the residual graph, the strict
        # rank cut is kept instead.
        # Clamp rather than trust: a negative percentage would slice from the
        # end of the ordering and silently invert the partition, putting the
        # lightest edges in the backbone.
        tau = min(max(float(self.p['tau']), 0.0), 100.0)
        order = sorted(range(len(weights)),
                       key=lambda i: (-weights[i], self.edge_refs[i]['from'],
                                      self.edge_refs[i]['to'],
                                      self.edge_refs[i].get('label', '')))
        n_back = int(round(len(order) * tau / 100.0))
        n_back = min(n_back, len(order))

        if 0 < n_back < len(order):
            boundary = weights[order[n_back - 1]]
            extended = n_back
            while extended < len(order) and weights[order[extended]] == boundary:
                extended += 1
            if extended < len(order):  # never absorb the whole graph
                n_back = extended

        back_pos = set(order[:n_back])
        w_tau = weights[order[n_back - 1]] if n_back else float('inf')

        backbone, residual = [], []
        for pos, (e, w) in enumerate(zip(self.edge_refs, weights)):
            e.setdefault('extra', {})
            e['extra']['W'] = round(w, 4)
            if pos in back_pos:
                e['extra']['partition'] = 'backbone'
                backbone.append(e)
            else:
                e['extra']['partition'] = 'residual'
                residual.append(e)

        print(f"        [TR-PSA] W_tau={w_tau:.4f} at tau={tau:g}% | "
              f"G_back={len(backbone)} edges, G_res={len(residual)} edges "
              f"(no node pruned; |V|={len(self.nodes)})")
        return node_mass, backbone, residual

    # Backward-compatible name for callers of the earlier API.
    def compute_backbone(self, **kw):
        mass, backbone, _residual = self.partition()
        return mass, backbone


TRPCI_Engine = TRPSA_Engine  # legacy alias


# ============================================================================
# 4. Reverse semantic traceback
# ============================================================================
class RCSDA_Engine:
    """Depth-bounded reverse semantic search inside G_res, seeded from four
    independently suppressible anchor classes.

    The single-anchor variant (A = A_net only) is reachable by passing
    anchor_classes=('A_net',). That configuration has a single point of
    failure: an attacker who routes command-and-control through a destination
    the host already contacts continuously produces no residual network node,
    and the search never starts. The other three classes key on host-side
    behaviour the egress choice does not control, which is why the default
    seeds from all four.
    """

    def __init__(self, params=None, anchor_classes=('A_net', 'A_inv', 'A_priv', 'A_drop')):
        self.p = dict(PARAMS)
        if params:
            self.p.update(params)
        self.anchor_classes = tuple(anchor_classes)
        self.num_hashes = int(self.p['n_hash'])
        self.prime = 4294967311
        rng = random.Random(42)
        self.perms = [(rng.randint(1, self.prime - 1), rng.randint(0, self.prime - 1))
                      for _ in range(self.num_hashes)]
        self._sig_cache = {}
        self._sim_cache = {}
        self.anchors = {}
        self.stats = {}

    # ---------------- Tokenization ----------------
    @staticmethod
    def _ngrams(text, n=3):
        s = str(text).lower().strip()
        if not s or s == 'none':
            return []
        if len(s) < n:
            return [s]
        return [s[i:i + n] for i in range(len(s) - n + 1)]

    def _text_tokens(self, node):
        """T_text(v): n-grams of the command line and the image path, i.e. the
        process's declared intent. An adversary controls all of it."""
        extra = node.get('extra', {}) or {}
        cmd = str(extra.get('cmd', '')).strip()
        image = str(extra.get('image', '') or extra.get('path', '')).strip()
        label = str(node.get('label', '')).split('\n')[0].strip()
        toks = []
        for part in (label, image, cmd):
            toks.extend(self._ngrams(part))
        return toks

    @staticmethod
    def _invariant_tokens(node):
        """B_inv(v): discrete behavioral invariants from eBPF tracepoints, its
        execution reality, which renaming a binary cannot mask. The parser
        records them at ingest time; this method only reads them back."""
        extra = node.get('extra', {}) or {}
        return list(extra.get('invariants', []) or [])

    def feature_set(self, node):
        """F(v) = T_text(v) ∪ B_inv(v)"""
        return set(self._text_tokens(node)) | set(self._invariant_tokens(node))

    def _signature(self, nid, node):
        """MinHash signature h(v), cached per node.

        The previous implementation recomputed both signatures on every pair
        comparison, so a node on p paths was hashed p times.
        """
        if nid in self._sig_cache:
            return self._sig_cache[nid]
        sig = [float('inf')] * self.num_hashes
        for t in self.feature_set(node):
            h_val = stable_hash(t) & 0xffffffff
            for i, (a, b) in enumerate(self.perms):
                ph = (a * h_val + b) % self.prime
                if ph < sig[i]:
                    sig[i] = ph
        self._sig_cache[nid] = sig
        return sig

    def _sim(self, node_map, u, v):
        """MinHash estimator of the Jaccard similarity between F(u) and F(v)."""
        key = (u, v) if u <= v else (v, u)  # the measure is symmetric
        if key in self._sim_cache:
            return self._sim_cache[key]
        su = self._signature(u, node_map.get(u, {}))
        sv = self._signature(v, node_map.get(v, {}))
        matches = sum(1 for i in range(self.num_hashes) if su[i] == sv[i])
        res = matches / float(self.num_hashes)
        self._sim_cache[key] = res
        return res

    def dev(self, node_map, child, parent, credited=None):
        """Deviation contributed by one backward hop child -> parent.

            omega * (1 - Sim(child, parent))  +  lambda_risk * (new risk nodes)

        The similarity term is the semantic distance between the two hybrid
        token sets, scaled by omega so that ordinary textual variation cannot
        by itself carry a path over the admission floor: at omega = 0.3 a hop
        contributes at most 0.3, and theta_valid = 1.5 needs more than five
        consecutive hops of near-maximal deviation.

        The risk term is what actually admits paths. It is credited once per
        node carrying a high-risk invariant, for either endpoint of the hop,
        and `credited` tracks which nodes a path has already paid for.

        Crediting both endpoints matters. Scoring only the child ties the bonus
        to walk direction: stepping back from a network sink into the process
        that allocated RWX, the risk-bearing node is the parent, so its
        invariant would be counted only if the walk happened to continue past
        it. A lineage of exactly one hop, sink <- payload, would then score
        0.3 and be discarded, which is the common shape when the payload's own
        spawn edge sits in the backbone.

        The risk term is additive and independent of the similarity, so an
        adversary who pads arguments until the two token sets match drives the
        first term to zero without touching the second.
        """
        sim = self._sim(node_map, parent, child)
        score = self.p['omega'] * (1.0 - sim)
        credited = credited if credited is not None else set()
        new_risk = set()
        for nid in (child, parent):
            if nid in credited:
                continue
            if set(self._invariant_tokens(node_map.get(nid, {}))) & R_HIGH:
                new_risk.add(nid)
        score += self.p['lambda_risk'] * len(new_risk)
        return score, sim, new_risk

    # ---------------- Anchor seeding ----------------
    def collect_anchors(self, nodes, residual_edges, drop_links=None):
        """Return {node_id: set(anchor classes)} over G_res.

        A_net   network endpoints whose connect edge survived into the
                residual graph.
        A_inv   nodes carrying a high-risk kernel invariant: writable and
                executable memory, a ptrace attach on something that is not
                the process's own descendant, or execution from an anonymous
                memory file descriptor.
        A_priv  a child holding an effective UID or a capability its parent did
                not. Downward transitions are excluded, since dropping
                privilege is what well-written daemons do.
        A_drop  one process writes a file and another later executes it, linked
                by (device, inode, generation) rather than by path, within
                delta_drop days, with the file outside package-manager control.

        Scoping differs by class, deliberately.

          - A_net is edge-scoped and has to be: routine egress is absorbed into
            the backbone, so a socket counts only if its connect edge survived
            into the residual graph. That is the whole reason a rare
            destination stands out.
          - The three host-side classes key on node properties the kernel
            observed. Gating them on edge incidence would suppress the anchor
            on exactly the busy, high-mass processes an intrusion tends to run
            through, which is backwards.

        Nothing is lost by that, because the residual constraint is enforced
        where it belongs: the traceback walks residual edges only, so an anchor
        whose every edge sits in the backbone yields a one-node path, clears
        nothing and raises no alert. This is also what separates the anchors
        from a plain rule engine, which fires on the primitive wherever it
        occurs rather than only where a residual lineage exists to trace.
        """
        node_map = {n['id']: n for n in nodes}
        residual_nodes = set()
        for e in residual_edges:
            residual_nodes.add(e['from'])
            residual_nodes.add(e['to'])

        anchors = {}

        def add(nid, cls):
            if nid not in node_map:
                return
            anchors.setdefault(nid, set()).add(cls)

        # --- A_net -------------------------------------------------------
        # This filter is also, by construction, an oracle available to an
        # adversary: routing C2 through a destination the organization already
        # contacts continuously produces no residual sink at all.
        if 'A_net' in self.anchor_classes:
            # Sorted, not set order: everything downstream inherits the order
            # anchors are inserted in, and Python randomizes string hashing
            # per interpreter run. Without this the same input can produce a
            # different report on the next run.
            for nid in sorted(residual_nodes):
                n = node_map.get(nid, {})
                if n.get('group') == 'net' or str(nid).startswith('net_'):
                    add(nid, 'A_net')

        # --- A_inv -------------------------------------------------------
        if 'A_inv' in self.anchor_classes:
            for nid, n in node_map.items():
                if set(self._invariant_tokens(n)) & R_HIGH:
                    add(nid, 'A_inv')

        # --- A_priv ------------------------------------------------------
        if 'A_priv' in self.anchor_classes:
            for e in residual_edges:
                u = node_map.get(e['from'], {})
                v = node_map.get(e['to'], {})
                if self._gained_privilege(u, v):
                    add(e['to'], 'A_priv')
            # A setuid on the process itself is the same transition without an
            # intervening edge; the parser tags it at ingest time.
            for nid, n in node_map.items():
                if (n.get('extra', {}) or {}).get('priv_raised'):
                    add(nid, 'A_priv')

        # --- A_drop ------------------------------------------------------
        if 'A_drop' in self.anchor_classes and drop_links:
            horizon = self.p['delta_drop_days'] * 86400
            for link in drop_links:
                if link.get('dt', 0) > horizon:
                    continue
                # The anchor is the executing process: a dropper that exits
                # after staging its payload is exactly what a lineage-based
                # link loses, so the (device,inode,generation) triple carries
                # the link instead of the process tree.
                add(link['executor'], 'A_drop')

        return anchors

    @staticmethod
    def _gained_privilege(parent, child):
        """True iff `child` holds an effective UID or a permitted capability
        that `parent` did not. Downward transitions return False."""
        pe = (parent.get('extra', {}) or {})
        ce = (child.get('extra', {}) or {})
        p_uid, c_uid = pe.get('uid'), ce.get('uid')
        if p_uid is not None and c_uid is not None:
            try:
                p_uid, c_uid = int(p_uid), int(c_uid)
                if c_uid == 0 and p_uid != 0:
                    return True
            except (TypeError, ValueError):
                pass
        p_caps = set(pe.get('caps', []) or [])
        c_caps = set(ce.get('caps', []) or [])
        if c_caps - p_caps:
            return True
        return False

    # ---------------- Depth-bounded reverse traceback ----------------
    def _trace_from_anchor(self, node_map, rev_adj, anchor, budget=None):
        """Backward BFS to depth D_max, keeping the single ancestral path with
        the maximum cumulative score.

        The walk is exhaustive up to the bounds: within the depth limit and the
        expansion caps it examines every simple backward path and returns the
        highest scoring one. No score-based pruning is applied. Dropping
        arrivals that look dominated (same node, same risk credits, lower
        score) is tempting and roughly eighty times faster, but it is not
        sound: two arrivals differing only in which nodes the path has already
        used have different onward reach, and on random graphs that loses an
        entire risk credit often enough to turn an alert into a miss. Work is
        bounded by the caps instead, and a seed that hits one is reported
        rather than silently truncated.

        Two corrections against the earlier version:
          - every prefix is scored, not only paths that happen to terminate at
            a parentless node. Under D_max = 8 a truncated path used to be
            discarded outright, which silently dropped long lineages.
          - the bound is on depth, not on work. Reverse adjacency is
            many-to-one at file and socket nodes, so a shared library opened by
            hundreds of processes explodes the frontier; the implementation
            caps expansions and abandons the seed on reaching the cap
            for it.
        """
        best = (0.0, [anchor], [])  # (score, reverse path, per-hop records)
        queue = [(anchor, [anchor], 0.0, [], frozenset())]
        expansions = 0
        cap = min(self.p['max_expansions'], max(budget, 0)) if budget is not None \
            else self.p['max_expansions']
        capped = False

        while queue:
            curr, path, score, steps, credited = queue.pop(0)
            if len(path) - 1 >= self.p['d_max']:
                continue
            for parent in rev_adj.get(curr, ()):
                if parent in path:  # a path may not revisit its own nodes
                    continue
                expansions += 1
                if expansions > cap:
                    capped = True
                    queue = []
                    break
                step, sim, new_risk = self.dev(node_map, curr, parent, credited)
                new_score = score + step
                new_credited = credited | new_risk
                new_path = path + [parent]
                new_steps = steps + [{'child': curr, 'parent': parent,
                                      'dev': round(step, 4), 'sim': round(sim, 4),
                                      'risk': bool(new_risk)}]
                if new_score > best[0]:
                    best = (new_score, new_path, new_steps)

                queue.append((parent, new_path, new_score, new_steps, new_credited))

        return best, capped, expansions

    def trace(self, nodes, residual_edges, drop_links=None):
        """Run the traceback from every anchor and return the extracted POI
        subgraph.

        Returns (poi_nodes, poi_edges, lineages, meta).
        """
        node_map = {n['id']: n for n in nodes}
        self._sig_cache.clear()
        self._sim_cache.clear()

        rev_adj = {}
        for e in residual_edges:
            u, v = e['from'], e['to']
            if u == v:
                continue  # self-loops carry no ancestry
            rev_adj.setdefault(v, []).append(u)
        for v in rev_adj:
            rev_adj[v] = sorted(set(rev_adj[v]))  # fixed expansion order, no duplicates

        anchors = self.collect_anchors(nodes, residual_edges, drop_links)
        self.anchors = anchors  # kept so callers can label nodes without recomputing
        per_class = {}
        for nid in sorted(anchors):
            for c in sorted(anchors[nid]):
                per_class[c] = per_class.get(c, 0) + 1
        self.stats = {'anchors_total': len(anchors), 'anchors_per_class': per_class}

        if per_class:
            summary = ", ".join(f"{c}={per_class[c]}" for c in sorted(per_class))
        else:
            summary = "none"
        print(f"        [R-CSDA] Anchors in G_res: {len(anchors)} ({summary})")

        if not anchors:
            # No anchor means no search, and we say so rather than reporting a
            # clean window: an unstartable search is not the same as a
            # window with nothing in it.
            return [], set(), [], {'y_hat': 0, 'reason': 'no anchor in residual graph',
                                   **self.stats}

        candidates = []
        capped_seeds = 0
        unexplored = 0
        budget = self.p['max_expansions_window']
        for anchor in sorted(anchors):
            classes = anchors[anchor]
            if budget <= 0:
                # Say so rather than quietly returning a result computed from
                # part of the anchor set.
                unexplored += 1
                continue
            (score, rev_path, steps), capped, spent = self._trace_from_anchor(
                node_map, rev_adj, anchor, budget)
            budget -= spent
            if capped:
                capped_seeds += 1
            if len(rev_path) < 2:
                continue
            # Admission: Score(BestPath) > theta_valid. For the A_inv class the
            # threshold is vacuous by construction, since lambda_risk fires on
            # the same condition that defines the class; it binds on the other
            # three.
            if score <= self.p['theta_valid']:
                continue
            candidates.append({
                'score': score,
                'path': rev_path[::-1],  # root -> anchor
                'steps': steps,
                'anchor': anchor,
                'classes': set(classes),
            })

        if capped_seeds:
            print(f"        [R-CSDA] {capped_seeds} seed(s) abandoned at the "
                  f"{self.p['max_expansions']} expansion cap.")
        if unexplored:
            print(f"        [R-CSDA] {unexplored} anchor(s) not searched: the "
                  f"{self.p['max_expansions_window']} expansion budget for this "
                  f"window was exhausted.")

        print(f"        [R-CSDA] {len(candidates)} path(s) cleared "
              f"theta_valid={self.p['theta_valid']}.")

        if not candidates:
            return [], set(), [], {'y_hat': 0, 'reason': 'no path cleared theta_valid',
                                   **self.stats}

        lineages = self._merge_by_lineage(candidates)
        selected = self._smart_k(lineages)

        poi_nodes, poi_edges = set(), set()
        for lin in selected:
            poi_nodes.update(lin['nodes'])
            poi_edges.update(lin['edges'])

        meta = {
            'y_hat': 1 if selected else 0,
            'lineages_before_merge': len(candidates),
            'lineages_after_merge': len(lineages),
            'poi_subgraphs': len(selected),
            'anchors_unsearched': unexplored,
            **self.stats,
        }
        self._report(node_map, selected)
        return sorted(poi_nodes), poi_edges, selected, meta

    @staticmethod
    def _merge_by_lineage(candidates):
        """Group candidate paths into lineages before anything is ranked.

        Paths that trace back to the same root ancestor describe the same
        lineage and are merged into one POI subgraph: their nodes and edges are
        unioned, the lineage keeps the best score, and the anchor classes that
        reached it are recorded together. An intrusion that trips three anchor
        classes therefore costs the analyst one subgraph rather than three, and
        the volume presented grows sublinearly in the number of anchors.

        Merging before ranking also keeps the admission floor meaningful. If
        paths were admitted per anchor, a lineage reachable from three classes
        would clear the floor three times on the strength of one risk event.

        The root ancestor is the grouping key rather than the highest-scoring
        node on the path: the highest-scoring node varies with which anchor the
        walk started from, so the same intrusion reached from a network sink
        and from its own RWX allocation would split into two subgraphs.
        """
        groups = {}
        for cand in candidates:
            root = cand['path'][0]
            g = groups.setdefault(root, {
                'key': root, 'score': 0.0, 'nodes': set(), 'edges': set(),
                'classes': set(), 'anchors': set(), 'paths': 0, 'best_path': [],
            })
            g['paths'] += 1
            g['classes'] |= cand['classes']
            g['anchors'].add(cand['anchor'])
            g['nodes'].update(cand['path'])
            for i in range(len(cand['path']) - 1):
                g['edges'].add((cand['path'][i], cand['path'][i + 1]))
            # Ties are broken on the path itself rather than on arrival order,
            # so the lineage reported for a given input is always the same one.
            if (cand['score'], cand['path']) > (g['score'], g['best_path']):
                g['score'] = cand['score']
                g['best_path'] = cand['path']
        return sorted(groups.values(), key=lambda g: (-g['score'], g['key']))

    def _smart_k(self, lineages):
        """Decide how many lineages to present.

        Ranks them by score, keeps one only while it stays above gamma times
        the best score, and stops at the first relative drop larger than eta.
        The cut therefore adapts to each window instead of being a global
        constant: a fixed top-K either truncates concurrent intrusions or
        floods the analyst on a quiet window.
        """
        if not lineages:
            return []
        gamma, eta = self.p['gamma'], self.p['eta']
        top = lineages[0]['score']
        print(f"        [Smart-K] S_1={top:.2f}, gamma*S_1={gamma * top:.2f}, eta={eta}")

        kept = []
        for i, lin in enumerate(lineages):
            if lin['score'] <= gamma * top:
                print(f"        [Smart-K] Cut at #{i + 1}: score {lin['score']:.2f} "
                      f"below gamma*S_1.")
                break
            if i > 0:
                prev = lineages[i - 1]['score']
                drop = (prev - lin['score']) / prev if prev else 0.0
                if drop > eta:
                    print(f"        [Smart-K] Elbow at #{i + 1}: "
                          f"{drop * 100:.0f}% drop exceeds eta.")
                    break
            kept.append(lin)
        return kept

    @staticmethod
    def _report(node_map, selected):
        if not selected:
            return
        print("-" * 60)
        for i, lin in enumerate(selected):
            path = lin['best_path']
            root = str(node_map.get(path[0], {}).get('label') or path[0]).replace('\n', ' ')
            tip = str(node_map.get(path[-1], {}).get('label') or path[-1]).replace('\n', ' ')
            classes = "+".join(sorted(lin['classes']))
            print(f"    [+] POI subgraph #{i + 1} (score {lin['score']:.2f}, "
                  f"{len(lin['nodes'])} nodes, anchors: {classes})")
            print(f"        Root cause : {root}")
            print(f"        Anchor     : {tip}")
        print("-" * 60)


# ============================================================================
# 5. Log Parser
# ============================================================================
class ProvenancePublicDirect:
    """Builds the provenance graph from a stream of eBPF audit events.

    Accepted event fields. Only pid and subtype are required; everything else
    is optional, and an older log that carries none of the newer fields is
    analysed with the anchor classes its data can support.

        pid, ppid, comm            process identity and name
        cgroup_id                  namespace scope, used when boot_id is absent
        boot_id, start_time        distinguish a recycled pid from its
                                   predecessor; without them a pid is assumed
                                   to name one process for the window
        cmd, args, exe             the command line and image path
        ts / timestamp             event time; without it edges still coalesce
                                   but write-then-execute pairs cannot be
                                   ordered or aged out
        uid / euid, caps           privilege state, for privilege-boundary
                                   anchors; a setuid event still raises one
                                   without them
        device, inode, generation  file identity that survives a rename; the
                                   path is used as a fallback
        dst_ip, dst_port, proto    socket identity; an address alone is fine
        subtype                    OPEN, CONNECT, DELETE, MEMFD, INJECT, MMAP,
                                   SETUID, and WRITE / EXEC where available

    Node keys:
      process  (boot_id, pid, start_time)  -- pid reuse must not merge lineages
      file     (device, inode, generation) -- survives a rename
      socket   the 5-tuple less the ephemeral port

    Repeated (subject, object, operation) triples coalesce into one edge
    carrying a count and first/last timestamps. Coalescing precedes centrality,
    so multiplicity does not inflate M(v).
    """

    def __init__(self, host_ip):
        self.host_ip = host_ip
        self.nodes = {}
        self.edge_map = {}
        self.pid_index = {}   # (boot_id, pid) -> id of the process currently live under it
        self.first_start = {}  # (boot_id, pid) -> first observed start time
        self.parent_of = {}  # proc_id -> proc_id, for the ptrace descendant test
        self.pending_inject = []  # resolved once the tree is complete
        self.file_writes = {}  # file key -> (proc_id, ts, path)
        self.file_execs = []  # (proc_id, file key, ts, path)
        self.drop_links = []

    # ---------------- node / edge helpers ----------------
    def add_node(self, nid, label, group, shape='dot', border='solid', extra_data=None):
        # Labels are coerced here, at the one place they are created. Fields
        # taken straight from an event are not guaranteed to be strings -- a
        # numeric dst_ip is enough -- and a non-string label survives all the
        # way to the reporting and styling passes before failing there on a
        # string operation, taking the whole window with it.
        if label is not None and not isinstance(label, str):
            label = str(label)
        if nid not in self.nodes:
            node = {'id': nid, 'label': label, 'group': group, 'shape': shape,
                    'extra': extra_data or {}}
            if border == 'dashed':
                node['shapeProperties'] = {'borderDashes': [5, 5]}
            self.nodes[nid] = node
        else:
            if label and not self.nodes[nid].get('label'):
                self.nodes[nid]['label'] = label
            if extra_data:
                for k, v in extra_data.items():
                    if k not in self.nodes[nid]['extra']:
                        self.nodes[nid]['extra'][k] = v

    def add_invariant(self, nid, *tokens):
        """Record B_inv(v) tokens on a node.

        Routine syscalls map to functional tokens; the high-risk primitives in
        R_high inject tokens that dominate the comparison. User-space
        obfuscation cannot rewrite these, though an attacker can still choose
        not to generate them.
        """
        if nid not in self.nodes:
            return
        inv = self.nodes[nid]['extra'].setdefault('invariants', [])
        for t in tokens:
            if t not in inv:
                inv.append(t)

    def add_edge(self, src, dst, label, color="#555", style="solid", extra=None, ts=None):
        key = (src, dst, label)
        if key not in self.edge_map:
            self.edge_map[key] = {'count': 1, 'color': color, 'style': style,
                                  'extra': extra or {}, 'first_ts': ts, 'last_ts': ts}
        else:
            rec = self.edge_map[key]
            rec['count'] += 1
            if extra:
                rec['extra'].update(extra)
            if ts is not None:
                if rec['first_ts'] is None or ts < rec['first_ts']:
                    rec['first_ts'] = ts
                if rec['last_ts'] is None or ts > rec['last_ts']:
                    rec['last_ts'] = ts

    # ---------------- identity ----------------
    def _id_proc(self, pid, ev=None, cg=0):
        """Identity of the process that is the SUBJECT of an event.

        Keyed on (boot_id, pid, start_time) when the telemetry supplies a start
        time, so a recycled pid produces a new node instead of splicing two
        unrelated lineages into one.

        Older telemetry carries no start time, only (cgroup_id, pid). Those
        events resolve through the same index as parent references, so a
        process observed once with a start time and once without still lands on
        a single node. Without that, a log whose format changes part way
        through the window splits a process in two and detaches, say, its
        memory allocation from the rest of what it did.
        """
        if ev:
            boot = ev.get('boot_id', ev.get('cgroup_id', cg))
            start = ev.get('start_time', ev.get('proc_start', ''))
        else:
            boot, start = cg, ''
        if start != '':
            self.pid_index[(boot, pid)] = f"p_{boot}_{pid}_{start}"
            return self.pid_index[(boot, pid)]
        return self._ref_proc(pid, boot)

    def _ref_proc(self, pid, boot):
        """Identity of a process REFERRED TO by another event: a ppid, or a
        ptrace target.

        These references carry no start time of their own, so they must be
        resolved against the process actually observed under that pid.
        Without the lookup every process would exist twice, once as a real
        node and once as a start-time-less stub, and the spawn edge would
        point at the stub: the tree fragments and no lineage can extend past
        a single hop.

        pid_index holds the currently live process for a (boot, pid); the
        pre-pass fills in processes whose own first event appears later in the
        file than the child that references them. A pid never observed as a
        subject falls back to a stub, which is the honest representation of a
        process the telemetry did not capture.
        """
        key = (boot, pid)
        if key in self.pid_index:
            return self.pid_index[key]
        start = self.first_start.get(key)
        if start is not None and start != '':
            return f"p_{boot}_{pid}_{start}"
        return f"p_{boot}_{pid}"

    def _prescan(self, fpath):
        """Record the first start time seen for each (boot_id, pid) so that a
        parent referenced before its own first event still resolves."""
        try:
            with open(fpath, 'r', encoding='utf-8-sig', errors='replace') as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        ev = json.loads(line)
                    except Exception:
                        continue
                    pid = ev.get('pid')
                    start = ev.get('start_time', ev.get('proc_start', ''))
                    if not pid or start == '':
                        continue
                    key = (ev.get('boot_id', ev.get('cgroup_id', 0)), pid)
                    self.first_start.setdefault(key, start)
        except Exception:
            pass

    def _id_file(self, name, ev=None, cg=0):
        """(device, inode, generation) when available, path otherwise. The
        triple is what lets A_drop survive a rename and the writer's death."""
        if ev is not None:
            dev, ino = ev.get('device', ev.get('dev')), ev.get('inode', ev.get('ino'))
            if dev is not None and ino is not None:
                gen = ev.get('generation', ev.get('i_generation', 0))
                return f"f_{dev}_{ino}_{gen}"
        return f"f_{stable_hash(str(name) + str(cg))}"

    @staticmethod
    def _id_sock(ev):
        """The 5-tuple less the ephemeral port, so repeated connections to the
        same service coalesce instead of forking a node per source port."""
        proto = ev.get('proto', ev.get('protocol', 'tcp'))
        dst = ev.get('dst_ip')
        dport = ev.get('dst_port', ev.get('dport', ''))
        return f"net_{proto}_{dst}_{dport}" if dport != '' else f"net_{dst}"

    # ---------------- ingest ----------------
    def ingest(self, fpath):
        self._prescan(fpath)
        count = skipped = 0
        try:
            # errors='replace', not strict: file names and argv on Linux are
            # byte strings and are not required to be valid UTF-8. Decoding
            # strictly makes one malformed byte anywhere in the file raise, and
            # since the read is one pass, every event in that window is lost.
            # A replacement character in one field costs far less. utf-8-sig
            # additionally drops a leading byte order mark, which would
            # otherwise make the first line of the file unparseable.
            with open(fpath, 'r', encoding='utf-8-sig', errors='replace') as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        self.process_event(json.loads(line))
                        count += 1
                    except Exception:
                        skipped += 1
            print(f"    [>] Ingested: {count} events (Skipped: {skipped})")
        except Exception as e:
            print(f"Error reading {fpath}: {e}")
        self.finalize_ingest()

    def process_event(self, ev):
        pid = ev.get('pid')
        ppid = ev.get('ppid')
        cg = ev.get('cgroup_id', 0)
        subtype = (ev.get('subtype') or '').upper()
        comm = ev.get('comm', 'u')
        ts = ev.get('ts', ev.get('timestamp', 0)) or 0
        try:
            ts = float(ts)
        except (TypeError, ValueError):
            ts = 0.0

        if not pid:
            return
        boot = ev.get('boot_id', cg)
        proc_id = self._id_proc(pid, ev, cg)
        parent_id = self._ref_proc(ppid, boot)

        raw_args = ev.get('args', '')
        if isinstance(raw_args, list):
            raw_args = " ".join(str(x) for x in raw_args)
        full_payload = f"{ev.get('cmd', '')} {raw_args}".strip() or comm

        existing = self.nodes.get(proc_id)
        current_cmd = existing['extra'].get('cmd', '') if existing else ""
        final_cmd = full_payload if len(full_payload) > len(current_cmd) else current_cmd

        # Effective UID and capabilities, which A_priv compares across an edge.
        uid = ev.get('euid', ev.get('uid'))
        caps = ev.get('caps', ev.get('cap_permitted'))
        if isinstance(caps, str):
            caps = [c for c in caps.replace(',', ' ').split() if c]

        proc_extra = {'pid': str(pid), 'cmd': final_cmd,
                      'image': ev.get('exe', ev.get('image', ''))}
        if uid is not None:
            proc_extra['uid'] = uid
        if caps:
            proc_extra['caps'] = caps

        self.add_node(proc_id, f"{comm}\n{pid}", 'proc', 'dot', 'solid', proc_extra)
        # Later events carry fresher privilege state than the first sighting.
        if uid is not None:
            prev_uid = self.nodes[proc_id]['extra'].get('uid')
            self.nodes[proc_id]['extra']['uid'] = uid
            try:
                if prev_uid is not None and int(uid) == 0 and int(prev_uid) != 0:
                    self.nodes[proc_id]['extra']['priv_raised'] = True
            except (TypeError, ValueError):
                pass
        if caps:
            self.nodes[proc_id]['extra']['caps'] = caps

        if str(ppid) != "0":
            self.add_node(parent_id, f"PID {ppid}", 'proc', 'dot', 'solid', {'pid': str(ppid)})
            self.add_edge(parent_id, proc_id, "spawn", ts=ts)
            self.parent_of[proc_id] = parent_id

        # ---------- high-risk invariants (R_high) ----------
        if subtype == 'MEMFD':
            name = ev.get('name', 'unknown')
            self.add_edge(proc_id, proc_id, f"MEMFD\n{name}", "#e67e22", "dashed",
                          {'type': 'Fileless Storage', 'name': name}, ts=ts)
            self.add_invariant(proc_id, "<<MEMFD>>")
            self.nodes[proc_id]['extra']['type'] = 'Fileless Storage'

        elif subtype == 'INJECT':
            target = ev.get('target_pid')
            tid = self._ref_proc(target, boot)
            self.add_node(tid, f"Target\n{target}", 'proc', 'dot', 'solid', {'pid': str(target)})
            self.add_edge(proc_id, tid, "PTRACE", "#e74c3c", "dashed",
                          {'attack_type': 'Process Injection'}, ts=ts)
            # The descendant qualifier matters: attaching to one's own child is
            # how debuggers and runtimes behave, so the invariant is only
            # emitted once the process tree is complete (finalize_ingest).
            self.pending_inject.append((proc_id, tid))

        elif subtype == 'MMAP':
            prot = ev.get('prot', '')
            if 'WRITE' in prot and 'EXEC' in prot:
                self.add_edge(proc_id, proc_id, "RWX", "#e74c3c", "solid",
                              {'risk': 'SHELLCODE'}, ts=ts)
                self.add_invariant(proc_id, "<<RWX_MEM>>")
                self.nodes[proc_id]['extra']['risk'] = 'SHELLCODE'

        # ---------- privilege transition (A_priv, not R_high) ----------
        elif subtype == 'SETUID':
            target_uid = ev.get('target_uid')
            self.add_edge(proc_id, proc_id, f"SETUID\nUID:{target_uid}", "#f39c12", "solid",
                          {'risk': 'PRIVESC', 'target_uid': target_uid}, ts=ts)
            self.add_invariant(proc_id, "<<SETUID>>")
            self.nodes[proc_id]['extra']['risk'] = 'PRIVESC'
            try:
                cur = self.nodes[proc_id]['extra'].get('uid')
                if int(target_uid) == 0 and (cur is None or int(cur) != 0):
                    # Upward only. Dropping privilege is what daemons do.
                    self.nodes[proc_id]['extra']['priv_raised'] = True
                self.nodes[proc_id]['extra']['uid'] = target_uid
            except (TypeError, ValueError):
                pass

        elif subtype == 'DELETE':
            fname = ev.get('filename')
            if fname:
                fid = self._id_file(fname, ev, cg)
                self.add_node(fid, fname.split('/')[-1], 'file', 'box', 'solid', {'path': fname})
                self.add_edge(proc_id, fid, "unlink", "#c0392b", "dotted",
                              {'action': 'DELETE'}, ts=ts)
                self.add_invariant(proc_id, "<<UNLINK>>")

        # ---------- write-then-execute (A_drop) ----------
        elif subtype in ('WRITE', 'CREATE'):
            fname = ev.get('filename')
            if fname:
                fid = self._id_file(fname, ev, cg)
                self.add_node(fid, fname.split('/')[-1], 'file', 'box', 'solid', {'path': fname})
                self.add_edge(proc_id, fid, "write", "#e67e22", "solid", {'action': 'WRITE'}, ts=ts)
                self.add_invariant(proc_id, "<<WRITE>>")
                self.file_writes[fid] = (proc_id, ts, fname)

        elif subtype in ('EXEC', 'EXECVE'):
            fname = ev.get('filename', ev.get('exe', ev.get('image')))
            self.add_invariant(proc_id, "<<EXEC>>")
            if fname:
                fid = self._id_file(fname, ev, cg)
                self.add_node(fid, fname.split('/')[-1], 'file', 'box', 'solid', {'path': fname})
                self.add_edge(proc_id, fid, "exec", "#95a5a6", "solid", {'action': 'EXEC'}, ts=ts)
                self.file_execs.append((proc_id, fid, ts, fname))

        elif subtype == 'OPEN':
            fname = ev.get('filename')
            if fname:
                fid = self._id_file(fname, ev, cg)
                self.add_node(fid, fname.split('/')[-1], 'file', 'box', 'solid', {'path': fname})
                self.add_edge(proc_id, fid, "open", ts=ts)
                self.add_invariant(proc_id, "<<OPEN>>")
                flags = str(ev.get('flags', '')).upper()
                if 'WRITE' in flags or 'WRONLY' in flags or 'RDWR' in flags or 'CREAT' in flags:
                    self.file_writes[fid] = (proc_id, ts, fname)

        elif subtype == 'CONNECT':
            dst = ev.get('dst_ip')
            if dst:
                nid = self._id_sock(ev)
                self.add_node(nid, dst, 'net', 'diamond', 'solid',
                              {'ip': dst, 'port': ev.get('dst_port', '')})
                self.add_edge(proc_id, nid, "connect", "#555", "dashed", ts=ts)
                self.add_invariant(proc_id, "<<CONNECT>>")

    # ---------------- post-ingest resolution ----------------
    def _is_descendant(self, candidate, ancestor, max_hops=64):
        cur, hops = candidate, 0
        while cur in self.parent_of and hops < max_hops:
            cur = self.parent_of[cur]
            if cur == ancestor:
                return True
            hops += 1
        return False

    def finalize_ingest(self):
        """Resolve the two facts that need the whole window: whether a ptrace
        target was a descendant, and which writes were later executed.

        Rebuilt from scratch on every call rather than appended to, so that
        ingesting a second file into the same builder -- a window split across
        several logs -- re-derives the links instead of counting the earlier
        ones again. Duplicated links would inflate the anchor count and make
        one staged payload look like several.
        """
        for proc_id, target_id in self.pending_inject:
            if not self._is_descendant(target_id, proc_id):
                self.add_invariant(proc_id, "<<INJECT>>")
                self.nodes[proc_id]['extra']['attack_type'] = 'Process Injection'

        self.drop_links = []
        seen = set()
        for exec_proc, fid, ets, path in self.file_execs:
            write = self.file_writes.get(fid)
            if not write:
                continue
            writer, wts, wpath = write
            if (writer, exec_proc, fid) in seen:
                continue
            if wts and ets and ets < wts:
                continue  # the execution predates the write
            if str(wpath).startswith(PKG_MANAGED_PREFIXES):
                continue  # package-manager control: this is what dpkg does all day
            seen.add((writer, exec_proc, fid))
            self.drop_links.append({
                'writer': writer, 'executor': exec_proc, 'file': fid,
                'path': wpath, 'dt': max(0.0, (ets or 0) - (wts or 0)),
            })
            self.nodes[exec_proc]['extra']['dropped_payload'] = wpath

    # ---------------- folding / export ----------------
    def fold_files(self, max_files_per_dir=5):
        dir_map = {}
        for nid, node in self.nodes.items():
            if node['group'] == 'file':
                path = node['extra'].get('path', '')
                if path:
                    dir_map.setdefault(os.path.dirname(path), []).append(nid)

        new_edge_map = {}
        redirect_map = {}
        protected = {l['file'] for l in self.drop_links}

        for directory, nids in dir_map.items():
            # A file carrying an A_drop link is never folded away: folding it
            # would delete the anchor the class exists to provide.
            nids = [n for n in nids if n not in protected]
            if len(nids) > max_files_per_dir:
                cluster_id = f"dir_{stable_hash(directory)}"
                file_list = []
                for old_id in nids:
                    old_node = self.nodes.get(old_id)
                    if old_node:
                        file_list.append(old_node['extra'].get('path', old_node['label']))
                self.add_node(cluster_id, f"{directory}/*\n({len(nids)} files)", 'file',
                              'box', 'dashed',
                              {'path': directory + "/*", 'file_list': file_list})
                self.nodes[cluster_id]['color'] = '#f1c40f'
                self.nodes[cluster_id]['size'] = 25
                for old_id in nids:
                    redirect_map[old_id] = cluster_id
                    self.nodes.pop(old_id, None)

        for (src, dst, label), info in self.edge_map.items():
            new_src = redirect_map.get(src, src)
            new_dst = redirect_map.get(dst, dst)
            # Drop an edge only if folding turned it into a self-loop that was
            # not one before; RWX / MEMFD self-loops must survive.
            if new_src == new_dst and src != dst:
                continue
            key = (new_src, new_dst, label)
            if key not in new_edge_map:
                new_edge_map[key] = info
            else:
                new_edge_map[key]['count'] += info['count']
        self.edge_map = new_edge_map

        # Keep the drop links pointing at nodes that still exist.
        for link in self.drop_links:
            link['file'] = redirect_map.get(link['file'], link['file'])

    def get_graph_data(self):
        final_nodes = list(self.nodes.values())
        final_edges = []
        for (src, dst, label), info in self.edge_map.items():
            extra = dict(info.get('extra') or {})
            extra['count'] = info['count']
            if info.get('first_ts') is not None:
                extra['first_ts'] = info['first_ts']
                extra['last_ts'] = info['last_ts']
            edge = {'from': src, 'to': dst, 'label': label,
                    'color': info['color'], 'font': {'size': 10, 'align': 'middle'},
                    'extra': extra}
            if info.get('style') == 'dashed':
                edge['dashes'] = True
            if src == dst:
                edge['smooth'] = {'type': 'curvedCW', 'roundness': 0.4}
            final_edges.append(edge)
        return final_nodes, final_edges


# ============================================================================
# 6. Orchestrator
# ============================================================================
class MultiSliceOrchestrator:
    def __init__(self, output_file, host_ip, anchor_classes=('A_net', 'A_inv', 'A_priv', 'A_drop')):
        self.output_file = output_file
        self.host_ip = host_ip
        self.anchor_classes = tuple(anchor_classes)
        self.snapshots = {}
        self.STYLE_CONFIG = {
            'proc': {'color': '#3498db', 'shape': 'dot'},
            'file': {'color': '#f1c40f', 'shape': 'box'},
            'net': {'color': '#2ecc71', 'shape': 'diamond'},
        }
        self.C_BACKBONE = "#00d2d3"

    def reduce_graph(self, nodes, edges, backbone_edges, must_keep_ids, max_nodes=1500,
                     max_edges=4000, must_keep_pairs=None):
        """Trim the graph for rendering only.

        backbone_edges is accepted for call compatibility and deliberately not
        used: the backbone touches nearly every node, so admitting its
        endpoints is the same as admitting everything.

        This runs after the partition and the traceback, so it never changes a
        detection result; it exists because a browser cannot lay out tens of
        thousands of nodes. Nodes are admitted in priority order until the cap
        is reached:

          1. everything on a reported lineage, plus any node carrying a
             high-risk invariant, a privilege escalation or a staged payload;
          2. the immediate neighbourhood of those, so a lineage is not shown
             stripped of its context;
          3. whatever else has the highest degree, which is what gives the
             remaining picture its shape.

        The cap is checked at every admission rather than after each tier.
        Admitting a whole tier first defeats the purpose: the backbone alone
        touches nearly every node in the window, so keeping all its endpoints
        up front leaves nothing to trim and the reduction becomes a no-op that
        only prints a message.
        """
        adj = {}
        for e in edges:
            adj.setdefault(e['from'], []).append(e['to'])
            adj.setdefault(e['to'], []).append(e['from'])

        keep = set()

        def admit(ids):
            """Add ids while there is room; return False once the cap is hit."""
            for nid in ids:
                if len(keep) >= max_nodes:
                    return False
                keep.add(nid)
            return True

        tier1 = list(must_keep_ids)
        for n in nodes:
            extra = n.get('extra', {}) or {}
            if (set(extra.get('invariants', []) or []) & R_HIGH
                    or extra.get('priv_raised') or extra.get('dropped_payload')):
                tier1.append(n['id'])
        room = admit(tier1)

        if room:
            neighbours = [nb for nid in sorted(keep) for nb in adj.get(nid, []) if nb not in keep]
            room = admit(neighbours)

        if room:
            by_degree = sorted((n['id'] for n in nodes if n['id'] not in keep),
                               key=lambda nid: (-len(adj.get(nid, [])), nid))
            admit(by_degree)

        final_nodes = [n for n in nodes if n['id'] in keep]
        final_edges = [e for e in edges if e['from'] in keep and e['to'] in keep]

        # Nodes are not what makes a page unrenderable; edges are. A window of
        # a few hundred processes each talking to a few hundred endpoints
        # stays under any node cap while producing six figures of edges and a
        # report tens of megabytes large, which no browser will lay out.
        # Edges are therefore capped as well, keeping the ones that carry the
        # finding first.
        if len(final_edges) > max_edges:
            keep_pairs = set(must_keep_pairs or ())

            def rank(e):
                extra = e.get('extra', {}) or {}
                if (e['from'], e['to']) in keep_pairs:
                    return 0                      # on a reported lineage
                if extra.get('risk') or extra.get('attack_type') or extra.get('type'):
                    return 1                      # a flagged behaviour
                if extra.get('partition') == 'residual':
                    return 2                      # inside the search space
                return 3                          # routine background

            ordered = sorted(range(len(final_edges)),
                             key=lambda i: (rank(final_edges[i]),
                                            final_edges[i]['from'],
                                            final_edges[i]['to'],
                                            final_edges[i].get('label', '')))
            dropped = len(final_edges) - max_edges
            chosen = set(ordered[:max_edges])
            final_edges = [e for i, e in enumerate(final_edges) if i in chosen]
            still = set()
            for e in final_edges:
                still.add(e['from'])
                still.add(e['to'])
            final_nodes = [n for n in final_nodes if n['id'] in still or n['id'] in set(must_keep_ids)]
            print(f"    [!] Display reduction: {len(nodes)} -> {len(final_nodes)} nodes, "
                  f"{len(final_edges)} edges; {dropped} routine edges omitted from the "
                  f"view (caps {max_nodes} nodes / {max_edges} edges).")
            return final_nodes, final_edges

        print(f"    [!] Display reduction: {len(nodes)} -> {len(final_nodes)} nodes, "
              f"{len(final_edges)} edges (caps {max_nodes} nodes / {max_edges} edges).")
        return final_nodes, final_edges

    def apply_visual_styles(self, nodes, edges, backbone_edges, attack_path_nodes,
                            attack_path_edges, anchors=None):
        bb_set = set((e['from'], e['to']) for e in backbone_edges)
        path_nodes_set = set(attack_path_nodes)
        path_edges_set = attack_path_edges
        anchors = anchors or {}

        C_TRACE_PATH = "#9b59b6"
        C_ANCHOR = "#ff0000"
        C_MEMFD = "#e67e22"
        C_THREAT = "#e74c3c"
        C_PRIV = "#f39c12"

        for e in edges:
            src, dst = e['from'], e['to']
            extra = e.get('extra', {}) or {}

            e['width'] = 1
            e['dashes'] = False
            e['color'] = {'color': '#444444', 'opacity': 0.1, 'inherit': False}

            if src == dst:
                e['smooth'] = {'enabled': True, 'type': 'curvedCW', 'roundness': 0.8}
                e['selfReferenceSize'] = 25
                e['selfReference'] = {'size': 25, 'angle': 0.785, 'renderBehindTheNode': False}

            is_memfd = extra.get('type') == 'Fileless Storage'
            is_ptrace = extra.get('attack_type') == 'Process Injection'
            is_rwx = extra.get('risk') == 'SHELLCODE'
            is_priv = extra.get('risk') == 'PRIVESC'

            if is_memfd or is_ptrace or is_rwx or is_priv:
                e['width'] = 4
                e['font'] = {'color': '#ffffff', 'size': 12, 'strokeWidth': 2,
                             'strokeColor': '#000000', 'align': 'top'}
                if is_memfd:
                    e['color'] = {'color': C_MEMFD, 'highlight': C_MEMFD, 'inherit': False}
                    e['dashes'] = True
                elif is_ptrace:
                    e['color'] = {'color': C_THREAT, 'highlight': C_THREAT, 'inherit': False}
                    e['dashes'] = True
                elif is_rwx:
                    e['color'] = {'color': C_THREAT, 'highlight': C_THREAT, 'inherit': False}
                elif is_priv:
                    e['color'] = {'color': C_PRIV, 'highlight': C_PRIV, 'inherit': False}
                continue

            # Which side an edge is on is read from the edge itself, not from
            # its endpoints. Two entities are often joined by several edges --
            # a process may open, write and execute the same file -- and those
            # edges can land on opposite sides of the cut. Keying the styling
            # on the node pair paints all of them the same, which tells the
            # analyst a routine interaction was part of the intrusion.
            #
            # A lineage is walked over residual edges only, so a backbone edge
            # between two lineage nodes was never on the path.
            part = extra.get('partition')
            on_lineage = (src, dst) in path_edges_set and part != 'backbone'
            in_backbone = part == 'backbone' if part else (src, dst) in bb_set

            if on_lineage:
                e['color'] = {'color': C_TRACE_PATH, 'highlight': C_TRACE_PATH, 'inherit': False}
                e['width'] = 4
                e['arrows'] = {'to': {'scaleFactor': 1.2}}
                e['label'] = e.get('label', '') + "\n[attack lineage]"
            elif in_backbone:
                # G_back is suppressed, not deleted: it stays on screen as
                # deprioritized context rather than removed, so an analyst
                # can widen the view without re-running anything.
                e['color'] = {'color': self.C_BACKBONE, 'opacity': 0.8, 'inherit': False}
                e['width'] = 1
                e['dashes'] = True

        poi_count = 0
        for n in nodes:
            # Labels come from the telemetry, so a node built from a truncated
            # or partial event may not have one; fall back to its id rather
            # than failing the whole render.
            if not n.get('label'):
                n['label'] = str(n['id'])
            grp = n.get('group', 'proc')
            style = self.STYLE_CONFIG.get(grp, self.STYLE_CONFIG['proc'])
            n['shape'] = style['shape']
            n['color'] = {'background': style['color'], 'border': style['color']}
            n['borderWidth'] = 2
            n['shadow'] = False

            classes = sorted(anchors.get(n['id'], []))
            if classes:
                n['extra']['anchor_classes'] = ", ".join(classes)
                n['extra']['anchor_meaning'] = "; ".join(
                    ANCHOR_CLASS_LABEL.get(c, c) for c in classes)

            if n['id'] in path_nodes_set:
                poi_count += 1
                n['size'] = 30
                if classes:
                    n['color']['border'] = C_ANCHOR
                    n['borderWidth'] = 4
                    n['extra']['poi_type'] = f"Anchor ({', '.join(classes)})"
                    if grp == 'net':
                        n['color']['background'] = C_ANCHOR
                    if "◆" not in n['label']:
                        n['label'] = "◆ " + n['label']
                else:
                    n['color']['border'] = C_TRACE_PATH
                    n['color']['background'] = "#f1c40f" if grp == 'file' else "#2c3e50"
                    n['extra']['poi_type'] = "Attack lineage node"
                    if "★" not in n['label']:
                        n['label'] = "★ " + n['label']

            if 'group' in n:
                del n['group']

        return poi_count

    def _slice_name(self, fpath):
        """A label for one window, unique across the files being processed.

        Snapshots are keyed by this name, so two windows sharing a file name in
        different directories would otherwise overwrite each other and one
        analysis would vanish from the report without any warning. Parent
        directories are prepended until the name is unique.
        """
        parts = os.path.normpath(fpath).split(os.sep)
        name = parts[-1]
        depth = 2
        while name in self.snapshots and depth <= len(parts):
            name = os.sep.join(parts[-depth:])
            depth += 1
        return name

    def process_sequence(self, file_pattern):
        files = sorted(glob.glob(file_pattern))
        if not files:
            print(f"[-] No files matched: {file_pattern}")
            return

        for fpath in files:
            slice_name = self._slice_name(fpath)
            print(f"--> Processing {slice_name}...")
            start_time = time.time()

            builder = ProvenancePublicDirect(self.host_ip)
            builder.ingest(fpath)
            builder.fold_files(max_files_per_dir=5)

            nodes, edges = builder.get_graph_data()
            print(f"    [+] Provenance graph: {len(nodes)} nodes, {len(edges)} edges")

            backbone_edges, residual_edges = [], list(edges)
            poi_nodes, poi_edges, anchors = [], set(), {}
            meta = {'y_hat': 0, 'reason': 'igraph unavailable'}

            if IGRAPH_AVAILABLE and nodes:
                # Phase 1-3: structural partition. Edges only; no node pruned.
                print("    [*] TR-PSA: partitioning G into G_back / G_res ...")
                trpsa = TRPSA_Engine(nodes, edges)
                node_mass, backbone_edges, residual_edges = trpsa.partition()
                for n in nodes:
                    if n['id'] in node_mass:
                        n['extra']['structural_mass'] = round(node_mass[n['id']], 4)

                # Phase 4: reverse semantic traceback inside G_res only.
                if residual_edges:
                    rcsda = RCSDA_Engine(anchor_classes=self.anchor_classes)
                    poi_nodes, poi_edges, lineages, meta = rcsda.trace(
                        nodes, residual_edges, builder.drop_links)
                    anchors = rcsda.anchors
                    by_id = {n['id']: n for n in nodes}
                    for lin in lineages:
                        for nid in lin['nodes']:
                            node = by_id.get(nid)
                            if node is not None:
                                node['extra']['path_score'] = round(lin['score'], 2)
                else:
                    print("    [-] G_res is empty: nothing to search.")
                    meta = {'y_hat': 0, 'reason': 'empty residual graph'}

            if len(nodes) > 2000 or len(edges) > 4000:
                nodes, edges = self.reduce_graph(nodes, edges, backbone_edges, poi_nodes,
                                                 must_keep_pairs=poi_edges)
                valid = set(n['id'] for n in nodes)
                backbone_edges = [e for e in backbone_edges if e['from'] in valid and e['to'] in valid]

            poi_count = self.apply_visual_styles(nodes, edges, backbone_edges,
                                                 poi_nodes, poi_edges, anchors)

            verdict = "ALERT" if meta.get('y_hat') else "no alert"
            print(f"    [+] G_back={len(backbone_edges)} edges | "
                  f"POI subgraphs={meta.get('poi_subgraphs', 0)} | "
                  f"POI nodes={poi_count} | window verdict: {verdict}")
            print(f"    [+] Slice completed in {time.time() - start_time:.2f}s")

            meta['anchor_config'] = "multi-anchor" if len(self.anchor_classes) > 1 else "single-anchor"
            meta['classes'] = ", ".join(self.anchor_classes)
            self.snapshots[slice_name] = {'nodes': nodes, 'edges': edges, 'meta': meta}

        self._finalize()

    @staticmethod
    def _embed_json(payload):
        """Serialize data for inclusion inside a <script> block.

        Process command lines and file paths come from the monitored host and
        can contain anything, including the literal string "</script>", which
        would close the block early and leave the rest of the payload as page
        markup. Escaping the three characters that can start a tag or an entity
        keeps the value a valid JSON string while making it inert as HTML.
        U+2028 and U+2029 are escaped because they are line terminators in
        JavaScript but legal inside a JSON string.
        """
        text = json.dumps(payload, default=str)
        return (text.replace('&', '\\u0026')
                    .replace('<', '\\u003c')
                    .replace('>', '\\u003e')
                    .replace('\u2028', '\\u2028')
                    .replace('\u2029', '\\u2029'))

    def _finalize(self):
        json_out = self._embed_json(self.snapshots) if self.snapshots else "{}"
        html_out = HTML_TEMPLATE.replace('__SNAPSHOTS_JSON__', json_out)
        # Create the destination directory rather than losing the whole
        # analysis to a missing folder at the last step.
        parent = os.path.dirname(os.path.abspath(self.output_file))
        try:
            os.makedirs(parent, exist_ok=True)
            with open(self.output_file, 'w', encoding='utf-8') as f:
                f.write(html_out)
        except OSError as exc:
            print(f"[-] Could not write {self.output_file}: {exc}")
            return
        print(f"[+] Dashboard generated: {self.output_file}")


class ReportHandler(http.server.SimpleHTTPRequestHandler):
    """Serves one directory with caching disabled, so a re-run is picked up."""

    def end_headers(self):
        self.send_header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0')
        self.send_header('Expires', '0')
        super().end_headers()

    def log_message(self, fmt, *args):  # keep the console readable
        pass


def start_web_server(port, host_ip, report_path, bind_address="127.0.0.1"):
    """Serve the report over HTTP.

    The handler is rooted at the report's own directory rather than the working
    directory. Two reasons: the printed URL has to be a path the server can
    actually resolve, which the raw --out value is not once it contains
    directories; and the working directory is normally where the audit logs
    sit, which is raw host telemetry that should not be published by starting a
    viewer. The bind address defaults to loopback for the same reason.
    """
    directory = os.path.dirname(os.path.abspath(report_path)) or "."
    filename = os.path.basename(report_path)

    # Flushed explicitly: this is the last thing printed before the process
    # blocks in serve_forever, so with stdout redirected to a file or a pipe
    # the buffer would otherwise never be written and the reader would see
    # nothing at all.
    print("=" * 60)
    print("    [WEB] Server online")
    print(f"    [+] Serving {directory} on {bind_address}:{port}")
    print(f"    [+] Access URL: http://{host_ip}:{port}/{filename}")
    print("    [!] Press Ctrl+C to stop the server")
    print("=" * 60, flush=True)

    def handler(*args, **kw):
        return ReportHandler(*args, directory=directory, **kw)

    class Server(socketserver.TCPServer):
        # Without this, stopping the viewer and starting it again inside the
        # kernel's TIME_WAIT interval fails with "port busy" even though
        # nothing is listening.
        allow_reuse_address = True

    try:
        with Server((bind_address, port), handler) as httpd:
            httpd.serve_forever()
    except OSError as e:
        print(f"[-] Error: port {port} is busy or permission denied. ({e})")
    except KeyboardInterrupt:
        print("\n[!] Server stopped.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description="TR-PSA + R-CSDA: automatic POI discovery in provenance graphs.")
    ap.add_argument("logs", nargs="?", default="./logs/audit_*.json",
                    help="glob pattern for eBPF audit logs (one window per file)")
    ap.add_argument("-o", "--out", default="tr-psa-rcsda.html")
    ap.add_argument("--host-ip", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--bind", default="127.0.0.1",
                    help="address to serve the report on (default: loopback only)")
    ap.add_argument("--single-anchor", action="store_true",
                    help="seed from network endpoints only; an attacker who routes "
                         "traffic through a destination the host already contacts "
                         "leaves this configuration with nothing to search")
    ap.add_argument("--tau", type=int, default=None, help="backbone cut-off percentile")
    ap.add_argument("--no-serve", action="store_true", help="write the report and exit")
    args = ap.parse_args()

    if args.tau is not None:
        if not 0 <= args.tau <= 100:
            ap.error("--tau is a percentage and must be between 0 and 100")
        PARAMS['tau'] = args.tau

    classes = ('A_net',) if args.single_anchor else ('A_net', 'A_inv', 'A_priv', 'A_drop')
    print(f"[i] Anchor configuration: {'single-anchor (A_net)' if args.single_anchor else 'multi-anchor (4 classes)'}")

    engine = MultiSliceOrchestrator(args.out, args.host_ip, anchor_classes=classes)
    engine.process_sequence(args.logs)

    if not args.no_serve and os.path.exists(args.out):
        start_web_server(args.port, args.host_ip, args.out, bind_address=args.bind)
    elif not os.path.exists(args.out):
        print(f"[-] Error: {args.out} was not found. Server start aborted.")
