use eframe::egui::{self, Color32, Pos2, Rect, Shape, Stroke, Vec2};

pub fn app_icon() -> egui::IconData {
    let n = 64u32;
    let mut rgba = vec![0u8; (n * n * 4) as usize];
    let bg = [10u8, 18, 32, 255];
    let cyan = [53u8, 211, 232, 255];
    let blue = [31u8, 117, 153, 255];
    for y in 0..n {
        for x in 0..n {
            let dx = if x < 8 {
                8 - x
            } else if x > 55 {
                x - 55
            } else {
                0
            };
            let dy = if y < 8 {
                8 - y
            } else if y > 55 {
                y - 55
            } else {
                0
            };
            if dx * dx + dy * dy <= 64 {
                put_pixel(&mut rgba, n, x, y, bg);
            }
        }
    }
    // LAN Admin mark: a central hub connected to four endpoint nodes.
    for (a, b) in [
        ((32.0, 32.0), (32.0, 15.0)),
        ((32.0, 32.0), (15.0, 32.0)),
        ((32.0, 32.0), (49.0, 32.0)),
        ((32.0, 32.0), (32.0, 49.0)),
    ] {
        draw_icon_line(&mut rgba, n, a, b, blue, 3.0);
    }
    for (cx, cy) in [(32.0, 13.0), (13.0, 32.0), (51.0, 32.0), (32.0, 51.0)] {
        for y in 0..n {
            for x in 0..n {
                if (x as f32 - cx).powi(2) + (y as f32 - cy).powi(2) <= 7.0f32.powi(2) {
                    put_pixel(&mut rgba, n, x, y, cyan);
                }
            }
        }
    }
    for y in 0..n {
        for x in 0..n {
            if (x as f32 - 32.0).powi(2) + (y as f32 - 32.0).powi(2) <= 7.0f32.powi(2) {
                put_pixel(&mut rgba, n, x, y, cyan);
            }
        }
    }
    egui::IconData {
        rgba,
        width: n,
        height: n,
    }
}

fn put_pixel(pixels: &mut [u8], size: u32, x: u32, y: u32, color: [u8; 4]) {
    let i = ((y * size + x) * 4) as usize;
    pixels[i..i + 4].copy_from_slice(&color);
}

fn draw_icon_line(
    pixels: &mut [u8],
    size: u32,
    a: (f32, f32),
    b: (f32, f32),
    color: [u8; 4],
    width: f32,
) {
    for y in 0..size {
        for x in 0..size {
            let (px, py) = (x as f32, y as f32);
            let (dx, dy) = (b.0 - a.0, b.1 - a.1);
            let t = (((px - a.0) * dx + (py - a.1) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
            let (qx, qy) = (a.0 + t * dx, a.1 + t * dy);
            if (px - qx).powi(2) + (py - qy).powi(2) <= width * width {
                put_pixel(pixels, size, x, y, color);
            }
        }
    }
}

#[derive(Clone, Copy)]
pub enum Icon {
    Network,
    Monitor,
    Report,
    Actions,
    Activity,
}

pub fn paint(ui: &mut egui::Ui, icon: Icon, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    draw(ui.painter(), rect, icon, color);
}

pub fn draw(painter: &egui::Painter, rect: Rect, icon: Icon, color: Color32) {
    let s = rect.width().min(rect.height());
    let stroke = Stroke::new((s * 0.09).max(1.35), color);
    let p = |x: f32, y: f32| Pos2::new(rect.left() + x * s, rect.top() + y * s);
    match icon {
        Icon::Network => {
            painter.line_segment([p(0.28, 0.32), p(0.66, 0.24)], stroke);
            painter.line_segment([p(0.30, 0.40), p(0.48, 0.69)], stroke);
            painter.line_segment([p(0.64, 0.34), p(0.54, 0.66)], stroke);
            for (x, y) in [(0.22, 0.24), (0.64, 0.16), (0.46, 0.65)] {
                painter.circle_filled(p(x, y), s * 0.12, color);
            }
        }
        Icon::Monitor => {
            painter.rect_stroke(
                Rect::from_min_max(p(0.12, 0.16), p(0.88, 0.70)),
                2.0,
                stroke,
            );
            painter.line_segment([p(0.50, 0.72), p(0.50, 0.86)], stroke);
            painter.line_segment([p(0.32, 0.88), p(0.68, 0.88)], stroke);
            painter.line_segment([p(0.23, 0.52), p(0.39, 0.52)], stroke);
            painter.line_segment([p(0.39, 0.52), p(0.48, 0.38)], stroke);
            painter.line_segment([p(0.48, 0.38), p(0.62, 0.57)], stroke);
            painter.line_segment([p(0.62, 0.57), p(0.77, 0.41)], stroke);
        }
        Icon::Report => {
            painter.rect_stroke(
                Rect::from_min_max(p(0.20, 0.12), p(0.80, 0.88)),
                2.0,
                stroke,
            );
            painter.line_segment([p(0.32, 0.35), p(0.68, 0.35)], stroke);
            painter.line_segment([p(0.32, 0.50), p(0.68, 0.50)], stroke);
            painter.line_segment([p(0.32, 0.65), p(0.56, 0.65)], stroke);
        }
        Icon::Actions => {
            let pts = [
                p(0.58, 0.08),
                p(0.28, 0.52),
                p(0.49, 0.52),
                p(0.40, 0.91),
                p(0.75, 0.40),
                p(0.54, 0.40),
            ];
            painter.add(Shape::convex_polygon(pts.to_vec(), color, Stroke::NONE));
        }
        Icon::Activity => {
            painter.line_segment([p(0.12, 0.78), p(0.88, 0.78)], stroke);
            painter.line_segment([p(0.20, 0.72), p(0.20, 0.52)], stroke);
            painter.line_segment([p(0.40, 0.72), p(0.40, 0.28)], stroke);
            painter.line_segment([p(0.60, 0.72), p(0.60, 0.44)], stroke);
            painter.line_segment([p(0.80, 0.72), p(0.80, 0.16)], stroke);
        }
    }
}

pub fn navigation_button(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    selected: bool,
) -> egui::Response {
    let size = Vec2::new(ui.available_width(), 36.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    let fill = if selected {
        Color32::from_rgb(22, 51, 72)
    } else if response.hovered() {
        Color32::from_rgb(22, 36, 57)
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 7.0, fill);
    let color = if selected {
        crate::ui::theme::ACCENT
    } else {
        crate::ui::theme::MUTED
    };
    let icon_rect = Rect::from_min_size(rect.min + Vec2::new(9.0, 9.0), Vec2::splat(18.0));
    draw(ui.painter(), icon_rect, icon, color);
    ui.painter().text(
        Pos2::new(rect.left() + 38.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(14.0),
        if selected {
            crate::ui::theme::TEXT
        } else {
            crate::ui::theme::MUTED
        },
    );
    response
}
