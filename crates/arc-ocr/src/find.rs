//! Text search over recognised boxes.

use arc_core::coords::Rect;

use crate::{Match, TextBox};

/// Longest run of adjacent boxes a query may span.
const MAX_RUN: usize = 8;

/// Case-insensitive search. `exact` matches a whole box (or a whole run of
/// adjacent boxes on the same line, joined by single spaces); otherwise
/// substring match. Boxes form one line when their vertical spans overlap by at
/// least half of the shorter height. Each result is the union rectangle of the
/// boxes it covers and their lowest confidence. Results are ordered
/// top-to-bottom, then left-to-right. When runs overlap, the shortest match
/// wins and ties go to the leftmost; matched boxes are then skipped, so results
/// never overlap.
pub fn find(boxes: &[TextBox], query: &str, exact: bool) -> Vec<Match> {
    let query = normalise(query);
    let mut matches = Vec::new();
    if query.is_empty() {
        return matches;
    }
    let texts: Vec<String> = boxes.iter().map(|b| normalise(&b.text)).collect();
    for line in line_indices(boxes) {
        let mut start = 0;
        while start < line.len() {
            let rest = &line[start..];
            let mut hit = None;
            'len: for len in 1..=MAX_RUN.min(rest.len()) {
                for (at, run) in rest.windows(len).enumerate() {
                    let text = joined(run, |i| texts[i].as_str());
                    let matched = if exact {
                        text == query
                    } else {
                        text.contains(&query)
                    };
                    if matched {
                        hit = Some((at, len));
                        break 'len;
                    }
                }
            }
            let Some((at, len)) = hit else {
                break;
            };
            let run = &line[start + at..start + at + len];
            let (rect, confidence) = union(boxes, run);
            let text = joined(run, |i| boxes[i].text.as_str());
            matches.push(Match {
                text,
                rect,
                confidence,
            });
            start += at + len;
        }
    }
    matches
}

/// Words separated by single spaces, lowercased.
fn normalise(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn joined<'a>(indices: &[usize], text: impl Fn(usize) -> &'a str) -> String {
    indices
        .iter()
        .flat_map(|&i| text(i).split_whitespace())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A line of recognised words, sorted left to right.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub text: String,
    /// Lowest confidence of the words on the line.
    pub confidence: f32,
    /// Union of the word boxes.
    pub rect: Rect,
}

/// Groups boxes into lines (top to bottom) and sorts each line left to right.
/// A box joins the current line when its vertical span overlaps the line's
/// span by at least half of the shorter height.
pub fn lines(boxes: &[TextBox]) -> Vec<Line> {
    line_indices(boxes)
        .into_iter()
        .map(|indices| {
            let (rect, confidence) = union(boxes, &indices);
            Line {
                text: joined(&indices, |i| boxes[i].text.as_str()),
                confidence,
                rect,
            }
        })
        .collect()
}

/// Groups boxes into lines (top to bottom) and sorts each line left to right.
/// A box joins the current line when its vertical span overlaps the line's
/// span by at least half of the shorter height.
fn line_indices(boxes: &[TextBox]) -> Vec<Vec<usize>> {
    let mut order: Vec<usize> = (0..boxes.len()).collect();
    order.sort_by_key(|&i| (boxes[i].rect.y, boxes[i].rect.x));
    let mut lines: Vec<([u32; 2], Vec<usize>)> = Vec::new();
    for i in order {
        let r = boxes[i].rect;
        let span = [r.y, r.y.saturating_add(r.height)];
        match lines.last_mut() {
            Some((range, indices)) if overlaps(*range, span) => {
                range[1] = range[1].max(span[1]);
                indices.push(i);
            }
            _ => lines.push((span, vec![i])),
        }
    }
    lines
        .into_iter()
        .map(|(_, mut indices)| {
            indices.sort_by_key(|&i| boxes[i].rect.x);
            indices
        })
        .collect()
}

/// `[top, bottom]` spans that share at least half of the shorter one.
fn overlaps(a: [u32; 2], b: [u32; 2]) -> bool {
    let shared = a[1].min(b[1]).saturating_sub(a[0].max(b[0]));
    shared.saturating_mul(2) >= (a[1] - a[0]).min(b[1] - b[0])
}

fn union(boxes: &[TextBox], indices: &[usize]) -> (Rect, f32) {
    let (mut x0, mut y0) = (u32::MAX, u32::MAX);
    let (mut x1, mut y1) = (0, 0);
    let mut confidence = 1.0_f32;
    for &i in indices {
        let r = boxes[i].rect;
        x0 = x0.min(r.x);
        y0 = y0.min(r.y);
        x1 = x1.max(r.x.saturating_add(r.width));
        y1 = y1.max(r.y.saturating_add(r.height));
        confidence = confidence.min(boxes[i].confidence);
    }
    (
        Rect {
            x: x0,
            y: y0,
            width: x1 - x0,
            height: y1 - y0,
        },
        confidence,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;

    fn tb(text: &str, x: u32, y: u32, width: u32, height: u32, confidence: f32) -> TextBox {
        TextBox {
            text: text.into(),
            confidence,
            rect: rect(x, y, width, height),
        }
    }

    fn rect(x: u32, y: u32, width: u32, height: u32) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn single_box_matches_as_a_whole() {
        let boxes = [tb("Open", 10, 20, 60, 24, 0.9)];
        let expected = vec![Match {
            text: "Open".into(),
            rect: rect(10, 20, 60, 24),
            confidence: 0.9,
        }];
        assert_eq!(find(&boxes, "open", true), expected);
        assert_eq!(find(&boxes, "open", false), expected);
        assert!(find(&boxes, "open file", true).is_empty());
        assert!(find(&boxes, "pen", true).is_empty());
    }

    #[test]
    fn adjacent_boxes_on_a_line_merge_into_one_run() {
        let boxes = [
            tb("Hello", 0, 0, 50, 20, 0.9),
            tb("World", 56, 3, 58, 18, 0.7),
            tb("Hello", 0, 40, 50, 20, 0.9),
        ];
        let hits = find(&boxes, "hello world", true);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].text, "Hello World");
        assert_eq!(hits[0].rect, rect(0, 0, 114, 21));
        assert_eq!(hits[0].confidence, 0.7);
    }

    #[test]
    fn exact_matches_a_whole_box_and_substring_matches_part_of_it() {
        let boxes = [
            tb("Cancel", 0, 0, 70, 20, 0.9),
            tb("Cancellation", 100, 0, 140, 20, 0.8),
        ];
        let exact = find(&boxes, "cancel", true);
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].text, "Cancel");
        let partial = find(&boxes, "cancel", false);
        assert_eq!(partial.len(), 2);
        assert_eq!(partial[1].text, "Cancellation");
    }

    #[test]
    fn lines_group_words_and_join_text() {
        let boxes = [
            tb("Save", 10, 10, 40, 20, 0.9),
            tb("Cancel", 100, 10, 60, 20, 0.8),
            tb("Next", 10, 50, 40, 20, 0.7),
        ];
        let got = lines(&boxes);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].text, "Save Cancel");
        assert_eq!(got[0].confidence, 0.8);
        assert_eq!(got[0].rect, rect(10, 10, 150, 20));
        assert_eq!(got[1].text, "Next");
    }

    #[test]
    fn search_ignores_case() {
        let boxes = [tb("Settings", 0, 0, 90, 20, 0.9)];
        assert_eq!(find(&boxes, "SETTINGS", true).len(), 1);
        assert_eq!(find(&boxes, "settings", true).len(), 1);
        assert_eq!(find(&boxes, "Etti", false).len(), 1);
        assert_eq!(find(&boxes, "ettin", true).len(), 0);
    }

    #[test]
    fn results_read_top_to_bottom_then_left_to_right() {
        let boxes = [
            tb("Save", 200, 100, 50, 20, 0.9),
            tb("Cancel", 300, 100, 70, 20, 0.9),
            tb("Open", 100, 0, 50, 20, 0.9),
            tb("Close", 200, 0, 60, 20, 0.9),
        ];
        let hits = find(&boxes, "e", false);
        let texts: Vec<&str> = hits.iter().map(|m| m.text.as_str()).collect();
        assert_eq!(texts, ["Open", "Close", "Save", "Cancel"]);
    }

    #[test]
    fn overlapping_runs_are_returned_once() {
        let boxes = [
            tb("New", 0, 0, 40, 20, 0.9),
            tb("York", 46, 0, 44, 20, 0.8),
            tb("City", 96, 0, 38, 20, 0.7),
        ];
        let hits = find(&boxes, "york city", false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].text, "York City");
        assert_eq!(hits[0].rect, rect(46, 0, 88, 20));

        let pairs = [
            tb("New", 0, 0, 40, 20, 0.9),
            tb("York", 46, 0, 44, 20, 0.9),
            tb("New", 200, 0, 40, 20, 0.9),
            tb("York", 246, 0, 44, 20, 0.9),
        ];
        let hits = find(&pairs, "new york", true);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].rect, rect(0, 0, 90, 20));
        assert_eq!(hits[1].rect, rect(200, 0, 90, 20));
    }

    #[test]
    fn punctuation_and_extra_spaces_are_tolerated() {
        let boxes = [
            tb(" Settings, ", 0, 0, 90, 20, 0.9),
            tb("New   York", 100, 0, 100, 20, 0.8),
        ];
        assert_eq!(find(&boxes, "settings", false).len(), 1);
        assert_eq!(find(&boxes, "settings", true).len(), 0);
        assert_eq!(find(&boxes, "  new\tYORK  ", true).len(), 1);

        let words = [
            tb("Hello", 0, 0, 50, 20, 0.9),
            tb("  World  ", 56, 0, 58, 20, 0.9),
        ];
        assert_eq!(find(&words, " hello   world ", true).len(), 1);
        assert!(find(&words, "   ", true).is_empty());
    }

    #[test]
    fn runs_are_at_most_eight_boxes_long() {
        let letters: Vec<TextBox> = (0..9).map(|i| tb("a", i * 12, 0, 10, 20, 0.9)).collect();
        assert_eq!(find(&letters, "a a a a a a a a", true).len(), 1);
        assert_eq!(find(&letters, "a a a a a a a a a", true).len(), 0);
    }
}
