//! Shared safety bounds and postorder walk for local and remote recursive
//! timestamp operations.

pub(super) const MAX_TOUCH_DEPTH: usize = 64;
pub(super) const MAX_TOUCH_ITEMS: usize = 10_000;

/// Children provider for the asynchronous postorder walk: the entries a
/// touch must not descend into are filtered out by the implementation.
pub(super) trait TouchWalk {
    type Path: Clone;

    fn children(
        &self,
        path: &Self::Path,
    ) -> impl std::future::Future<Output = Result<Vec<(Self::Path, bool)>, (u16, String)>>;
}

/// The postorder stack algorithm shared by the sync and async touch
/// walkers. `$list` evaluates to the children of the current directory as
/// `(path, is_dir)` pairs; the trailing tokens append `.await` in the
/// async form. Both forms refuse with `(status, message)`.
macro_rules! collect_touch_targets_body {
    ($root:expr, $list:expr, $($await:tt)*) => {{
        let mut targets: Vec<_> = Vec::new();
        let mut stack = vec![($root, 0usize, false)];
        while let Some((cur_path, depth, visited_children)) = stack.pop() {
            if targets.len() >= MAX_TOUCH_ITEMS {
                return Err((
                    400,
                    format!("Recursive timestamp limit ({MAX_TOUCH_ITEMS} entries) reached."),
                ));
            }
            if visited_children {
                targets.push(cur_path);
                continue;
            }
            if depth >= MAX_TOUCH_DEPTH {
                return Err((
                    400,
                    format!("Directory nesting limit ({MAX_TOUCH_DEPTH}) exceeded."),
                ));
            }
            let children = ($list)(&cur_path) $($await)*?;
            stack.push((cur_path.clone(), depth, true));
            for (child_path, is_dir) in children {
                if is_dir {
                    stack.push((child_path, depth + 1, false));
                } else {
                    if targets.len() >= MAX_TOUCH_ITEMS {
                        return Err((
                            400,
                            format!("Recursive timestamp limit ({MAX_TOUCH_ITEMS} entries) reached."),
                        ));
                    }
                    targets.push(child_path);
                }
            }
        }
        Ok(targets)
    }};
}

/// Postorder collection for walkers whose listing needs a live session:
/// every directory after its own children, bounded by [`MAX_TOUCH_ITEMS`]
/// and [`MAX_TOUCH_DEPTH`].
pub(super) async fn collect_touch_targets<W: TouchWalk>(
    walk: &W,
    root: W::Path,
) -> Result<Vec<W::Path>, (u16, String)> {
    collect_touch_targets_body!(root, |path| walk.children(path), .await)
}

/// The same walk for listings that never wait — the local recursive touch
/// answers from the synchronous dispatcher and must not become a future.
pub(super) fn collect_touch_targets_sync<P: Clone>(
    root: P,
    list: impl Fn(&P) -> Result<Vec<(P, bool)>, (u16, String)>,
) -> Result<Vec<P>, (u16, String)> {
    collect_touch_targets_body!(root, list,)
}
