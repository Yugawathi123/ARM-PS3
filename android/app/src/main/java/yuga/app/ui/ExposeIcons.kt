package yuga.app.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.unit.dp

/**
 * Expose's own line icons (24 x 24, 2 px stroke), drawn for this app: no icon library, no download, no licence
 * question, and a few hundred bytes in the APK. Tinted by Icon(), like Material icons.
 */
object ExposeIcons {
    private fun icon(name: String, vararg d: String): ImageVector =
        ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f).apply {
            d.forEach {
                addPath(addPathNodes(it), stroke = SolidColor(Color.Black), strokeLineWidth = 2f,
                    strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round)
            }
        }.build()

    private const val SHIELD = "M12 3 L19 6 V11 C19 15.5 16 19 12 21 C8 19 5 15.5 5 11 V6 Z"
    private const val CIRCLE = "M3 12 A9 9 0 1 0 21 12 A9 9 0 1 0 3 12"

    val Shield = icon("shield", SHIELD)
    val ShieldCheck = icon("shield_check", SHIELD, "M9 12 L11 14 L15 10")
    val Warning = icon("warning", "M12 3.5 L21.5 20 H2.5 Z", "M12 9.5 V13.5", "M12 16.8 V17")
    val Octagon = icon("alert_octagon", "M8 3 H16 L21 8 V16 L16 21 H8 L3 16 V8 Z", "M12 7.5 V12.5", "M12 16 V16.2")
    val Question = icon("question", CIRCLE, "M9.5 9.5 A2.5 2.5 0 1 1 12 12 V13.5", "M12 16.8 V17")
    val Info = icon("info", CIRCLE, "M12 11 V16", "M12 8 V8.2")
    val Home = icon("home", "M3 11 L12 4 L21 11", "M5 9.5 V20 H19 V9.5", "M10 20 V14 H14 V20")
    val Learn = icon("learn", "M4 5 C7 4 10 4 12 6 C14 4 17 4 20 5 V19 C17 18 14 18 12 20 C10 18 7 18 4 19 Z", "M12 6 V20")
    val Clock = icon("history", CIRCLE, "M12 7 V12 L15.5 14")
    val Sliders = icon("settings", "M4 6 H20", "M4 12 H20", "M4 18 H20", "M8 4 V8", "M15 10 V14", "M10 16 V20")
    val Clipboard = icon("paste", "M8.5 4.5 H6 V21 H18 V4.5 H15.5", "M9 3 H15 V6.5 H9 Z")
    val Search = icon("search", "M4.5 11 A6.5 6.5 0 1 0 17.5 11 A6.5 6.5 0 1 0 4.5 11", "M16 16 L21 21")
    val Close = icon("close", "M6 6 L18 18", "M18 6 L6 18")
    val ChevronDown = icon("expand", "M6 9 L12 15 L18 9")
    val Back = icon("back", "M15 5 L8 12 L15 19")
    val Arrow = icon("arrow", "M5 12 H19", "M13 6 L19 12 L13 18")
    val Phone = icon("phone", "M5 4 H9 L11 9 L8.5 10.5 C9.5 12.5 11.5 14.5 13.5 15.5 L15 13 L20 15 V19 C20 20 19 21 18 21 C10 20.5 3.5 14 3 6 C3 5 4 4 5 4 Z")
    val Globe = icon("website", CIRCLE, "M3 12 H21", "M12 3 C15 6 15 18 12 21 C9 18 9 6 12 3")
    val Block = icon("block", CIRCLE, "M5.6 5.6 L18.4 18.4")
    val Trash = icon("delete", "M4 7 H20", "M9 7 V4 H15 V7", "M6 7 L7 21 H17 L18 7", "M10 11 V17", "M14 11 V17")
    val Lock = icon("lock", "M5 11 H19 V21 H5 Z", "M8 11 V7.5 A4 4 0 0 1 16 7.5 V11")
    val Message = icon("message", "M4 5 H20 V16 H10 L6 20 V16 H4 Z")
    val Link = icon("link", "M10 14 L14 10", "M9 7.5 L11 5.5 A3.5 3.5 0 0 1 18.5 13 L16.5 15", "M15 16.5 L13 18.5 A3.5 3.5 0 0 1 5.5 11 L7.5 9")
    val Sparkle = icon("ai", "M12 3 L13.6 9.2 L20 12 L13.6 14.8 L12 21 L10.4 14.8 L4 12 L10.4 9.2 Z")
    val Check = icon("check", "M5 12.5 L10 17.5 L19 7")
    val Flame = icon("streak", "M12 3 C13 7 18 9 18 14 A6 6 0 0 1 6 14 C6 11 8 9.5 9 8 C9.5 10 10.5 11 11.5 11 C11 8 11.5 5 12 3 Z")
    val Parcel = icon("parcel", "M3 7 L12 3 L21 7 V17 L12 21 L3 17 Z", "M3 7 L12 11 L21 7", "M12 11 V21")
    val Briefcase = icon("job", "M3 8 H21 V20 H3 Z", "M9 8 V5 H15 V8", "M3 13 H21")
    val Badge = icon("police", SHIELD, "M12 8 L13 10.8 H15.8 L13.6 12.6 L14.4 15.4 L12 13.8 L9.6 15.4 L10.4 12.6 L8.2 10.8 H11 Z")
    val IdCard = icon("kyc", "M3 5 H21 V19 H3 Z", "M7 10 A2 2 0 1 0 11 10 A2 2 0 1 0 7 10", "M5.5 16 C6.5 13.8 11.5 13.8 12.5 16", "M14.5 9 H18.5", "M14.5 13 H18.5")
    val Rupee = icon("upi", "M7 4 H17", "M7 8 H17", "M7 4 C13.5 4 13.5 12 7 12 L15 20")
    val TextSize = icon("text_size", "M3 18 L7.5 6 L12 18", "M4.7 14 H10.3", "M14 18 L17 10 L20 18", "M15 15.5 H19")
    val Moon = icon("theme", "M20 14.5 A8 8 0 1 1 9.5 4 A6.5 6.5 0 0 0 20 14.5 Z")
    val Contrast = icon("contrast", CIRCLE, "M12 3 V21", "M12 7 H16.5", "M12 11 H20.5", "M12 15 H19")
    val Undo = icon("undo", "M9 7 L4 12 L9 17", "M4 12 H15 A5 5 0 0 1 15 22")
}
