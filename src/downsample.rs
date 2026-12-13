use serde_json::{Value, json};

pub(crate) type Point = (i64, f64);

pub(crate) fn summarize(mut points: Vec<Point>, max_points: usize) -> Option<Value> {
    points.sort_by_key(|point| point.0);
    let latest = points.last()?.1;
    let min = points.iter().map(|point| point.1).reduce(f64::min)?;
    let max = points.iter().map(|point| point.1).reduce(f64::max)?;
    let avg = mean(&points);
    let sampled = match max_points {
        1 => vec![*points.last()?],
        _ if points.len() <= max_points => points,
        _ => {
            let mut sampled = vec![points[0]];
            for bucket in 0..max_points - 2 {
                let start = 1 + bucket * (points.len() - 2) / (max_points - 2);
                let end = 1 + (bucket + 1) * (points.len() - 2) / (max_points - 2);
                sampled.push((
                    points[start + (end - start) / 2].0,
                    mean(&points[start..end]),
                ));
            }
            sampled.push(*points.last()?);
            sampled
        }
    };
    Some(json!({"min":min,"max":max,"avg":avg,"latest":latest,"points":sampled}))
}

fn mean(points: &[Point]) -> f64 {
    let scale = points.iter().map(|point| point.1.abs()).fold(0.0, f64::max);
    if scale == 0.0 {
        return 0.0;
    }
    let normalized = points.iter().map(|point| point.1 / scale).sum::<f64>();
    (normalized / points.len() as f64).clamp(-1.0, 1.0) * scale
}
