//! Auto-layout: layered left to right by depth (longest path from a root), a spanning tree for
//! the vertical order, and a tidy placement where leaves take consecutive slots and a parent sits
//! at the middle of its children.
//!
//! The result depends only on the node ids, widths and edges, never on input order: nodes are
//! sorted by a stable key first, so a re-sync with the same facts gives the same picture.

/// Left margin of the first layer and top margin of the first slot (full-zoom cells).
pub(crate) const X0: i32 = 2;
pub(crate) const Y0: i32 = 1;
/// Cells between the widest node of a layer and the next layer.
pub(crate) const GAP: i32 = 5;
/// Rows per leaf slot: a 4-row node plus 3 rows of air.
pub(crate) const PITCH: i32 = 7;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Layout {
    /// world position (full-zoom cells) per node
    pub pos: Vec<(i32, i32)>,
    pub layer: Vec<usize>,
    /// the spanning-tree parent (the deepest parent one layer or more to the left)
    pub parent: Vec<Option<usize>>,
    /// depth in the spanning tree (the tree form indents by this)
    pub tree_depth: Vec<usize>,
    /// nodes in tree order (DFS from the roots); Tab follows it
    pub order: Vec<usize>,
    /// cells from its layer to the next, per node
    pub pitch: Vec<i32>,
    /// for a node in a later column of a [`fold`]ed list: the x of the first column and the y of the free
    /// row above the list, where its edge crosses over
    pub bus: Vec<Option<(i32, i32)>>,
    /// width in cells and height in leaf slots
    pub size: (i32, i32),
}

/// `keys[i]` orders siblings and roots (smaller first); `widths[i]` is the full-zoom node width;
/// `edges` are (parent, child) indices.
pub(crate) fn layout(keys: &[(u8, i64)], widths: &[i32], edges: &[(usize, usize)]) -> Layout {
    let n = keys.len();
    let mut out = Layout { pos: vec![(X0, Y0); n], layer: vec![0; n], parent: vec![None; n], tree_depth: vec![0; n], order: Vec::with_capacity(n), pitch: vec![GAP; n], bus: vec![None; n], size: (0, 0) };
    if n == 0 {
        return out;
    }
    let by_key = |a: &usize, b: &usize| keys[*a].cmp(&keys[*b]).then(a.cmp(b));

    let mut kids: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut parents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &(a, b) in edges {
        if a < n && b < n && a != b && !kids[a].contains(&b) {
            kids[a].push(b);
            parents[b].push(a);
        }
    }
    for k in kids.iter_mut() {
        k.sort_by(by_key);
    }
    for p in parents.iter_mut() {
        p.sort_by(by_key);
    }

    // 1. layers: longest path (Kahn); nodes on a cycle get one more than their placed parents
    let mut indeg: Vec<usize> = parents.iter().map(Vec::len).collect();
    let mut placed = vec![false; n];
    let mut queue: Vec<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
    queue.sort_by(by_key);
    let mut head = 0;
    while head < queue.len() {
        let p = queue[head];
        head += 1;
        placed[p] = true;
        for &c in &kids[p] {
            out.layer[c] = out.layer[c].max(out.layer[p] + 1);
            indeg[c] -= 1;
            if indeg[c] == 0 {
                queue.push(c);
            }
        }
    }
    let mut rest: Vec<usize> = (0..n).filter(|&i| !placed[i]).collect();
    rest.sort_by(by_key);
    for &i in &rest {
        out.layer[i] = parents[i].iter().filter(|&&p| placed[p]).map(|&p| out.layer[p] + 1).max().unwrap_or(0);
        placed[i] = true;
    }

    // 2. spanning tree: the parent in the deepest layer left of the child
    for (c, ps) in parents.iter().enumerate() {
        out.parent[c] = ps.iter().copied().filter(|&p| out.layer[p] < out.layer[c]).max_by(|a, b| out.layer[*a].cmp(&out.layer[*b]).then(by_key(b, a)));
    }
    let mut tkids: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (c, p) in out.parent.iter().enumerate() {
        if let Some(p) = *p {
            tkids[p].push(c);
        }
    }
    for k in tkids.iter_mut() {
        k.sort_by(by_key);
    }
    let mut roots: Vec<usize> = (0..n).filter(|&i| out.parent[i].is_none()).collect();
    roots.sort_by(by_key);

    // 3. tidy y: iterative DFS; leaves take consecutive slots, parents the middle of their kids
    let mut slot = 0;
    let mut stack: Vec<(usize, usize, bool)> = roots.iter().rev().map(|&r| (r, 0, false)).collect();
    let mut seen = vec![false; n];
    while let Some((v, d, done)) = stack.pop() {
        if done {
            let ys: Vec<i32> = tkids[v].iter().map(|&c| out.pos[c].1).collect();
            out.pos[v].1 = match (ys.first(), ys.last()) {
                (Some(a), Some(b)) => (a + b) / 2,
                _ => {
                    slot += 1;
                    Y0 + (slot - 1) * PITCH
                }
            };
            continue;
        }
        if seen[v] {
            continue;
        }
        seen[v] = true;
        out.tree_depth[v] = d;
        out.order.push(v);
        stack.push((v, d, true));
        for &c in tkids[v].iter().rev() {
            stack.push((c, d + 1, false));
        }
    }

    // 4. x: each layer starts after the widest node of the layer before, plus the gap
    let layers = out.layer.iter().copied().max().unwrap_or(0) + 1;
    let mut maxw = vec![0; layers];
    for i in 0..n {
        maxw[out.layer[i]] = maxw[out.layer[i]].max(widths[i]);
    }
    let mut xs = vec![X0; layers];
    for l in 1..layers {
        xs[l] = xs[l - 1] + maxw[l - 1] + GAP;
    }
    for i in 0..n {
        out.pos[i].0 = xs[out.layer[i]];
        out.pitch[i] = maxw[out.layer[i]] + GAP;
    }
    out.size = (xs[layers - 1] + maxw[layers - 1] - X0, slot);
    out
}

/// The same tree with every list of siblings taller than `rows` slots folded into columns, filled top to
/// bottom and left to right. A subtree stays in one piece, and the children of one column line up.
pub(crate) fn fold(tree: &Layout, widths: &[i32], rows: i32) -> Layout {
    let n = tree.parent.len();
    let mut out = tree.clone();
    // node n stands above the roots
    let up = |v: usize| tree.parent[v].unwrap_or(n);
    let mut kids: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    for &v in &tree.order {
        kids[up(v)].push(v);
    }

    // 1. bottom up: the height of every subtree, and each child's column and first slot in it
    let (mut high, mut col, mut top) = (vec![1; n + 1], vec![0usize; n], vec![0; n]);
    let mut col_w: Vec<Vec<i32>> = vec![Vec::new(); n + 1];
    for v in tree.order.iter().rev().copied().chain([n]) {
        let folds = kids[v].len() > 1 && kids[v].iter().map(|&c| high[c]).sum::<i32>() > rows;
        // a folded list keeps one row free above it for the edges to its later columns
        let head = i32::from(folds && v != n);
        let (mut k, mut y, mut tallest) = (0, head, head);
        for &c in &kids[v] {
            if folds && y > head && y + high[c] > rows {
                (k, y) = (k + 1, head);
            }
            (col[c], top[c]) = (k, y);
            y += high[c];
            tallest = tallest.max(y);
            if col_w[v].len() <= k {
                col_w[v].push(0);
            }
            col_w[v][k] = col_w[v][k].max(widths[c]);
        }
        if !kids[v].is_empty() {
            high[v] = tallest;
        }
    }

    // 2. bottom up: how far every subtree reaches to the right, and where the columns of its list start
    let mut reach = vec![0; n + 1];
    let mut col_x: Vec<Vec<i32>> = vec![Vec::new(); n + 1];
    for v in tree.order.iter().rev().copied().chain([n]) {
        let mut wide = vec![0; col_w[v].len()];
        for &c in &kids[v] {
            wide[col[c]] = wide[col[c]].max(reach[c]);
        }
        if v < n {
            out.pitch[v] = col_w[up(v)][col[v]] + GAP;
            reach[v] = out.pitch[v];
        }
        let from = reach[v];
        for w in wide {
            col_x[v].push(reach[v] - from);
            reach[v] += w;
        }
    }

    // 3. top down: a list starts right of its parent
    let mut at = vec![0; n + 1];
    for &v in &tree.order {
        let p = up(v);
        at[v] = at[p] + top[v];
        let x = if p == n { X0 } else { out.pos[p].0 + out.pitch[p] };
        out.pos[v].0 = x + col_x[p][col[v]];
        out.pos[v].1 = Y0 + at[v] * PITCH;
        out.bus[v] = (p != n && col[v] > 0).then(|| (x, Y0 + at[p] * PITCH));
    }
    // 4. bottom up: a parent sits halfway down its list
    for &v in tree.order.iter().rev() {
        if let (Some(&a), Some(&b)) = (kids[v].first(), kids[v].last()) {
            out.pos[v].1 = if col[b] > 0 { Y0 + at[v] * PITCH + high[v] * PITCH / 2 } else { (out.pos[a].1 + out.pos[b].1) / 2 };
        }
    }
    out.size = (reach[n], if n == 0 { 0 } else { high[n] });
    out
}
