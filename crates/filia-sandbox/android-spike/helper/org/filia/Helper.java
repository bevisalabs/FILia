// FILia Android helper (prototype, plan B.3 item 7): opens one file with the parser APIs
// an app would use, inside the guest, without UI. Run as a plain dex with app_process:
//   CLASSPATH=/data/local/tmp/filia-helper.dex app_process /system/bin org.filia.Helper MODE FILE
// MODE: pdf | image | exif | meta | extract | all (all = every mode that fits the file).
// Prints one "FILIA-HELPER mode=... ok|error ..." line per mode; exit 0 even on parser errors
// (they are results), 2 on bad usage. Built against android.jar API 23 (Ubuntu
// android-sdk-platform-23) with dx; newer APIs (ImageDecoder) by reflection.
package org.filia;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.pdf.PdfRenderer;
import android.media.ExifInterface;
import android.media.MediaExtractor;
import android.media.MediaFormat;
import android.media.MediaMetadataRetriever;
import android.os.ParcelFileDescriptor;
import java.io.File;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;

public class Helper {
    static void out(String mode, String msg) {
        System.out.println("FILIA-HELPER mode=" + mode + " " + msg);
    }

    static void pdf(File f) throws Exception {
        ParcelFileDescriptor fd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
        PdfRenderer r = new PdfRenderer(fd);
        int n = r.getPageCount();
        int rendered = 0;
        for (int i = 0; i < n && i < 20; i++) {
            PdfRenderer.Page p = r.openPage(i);
            int w = Math.max(1, Math.min(2000, p.getWidth())), h = Math.max(1, Math.min(2000, p.getHeight()));
            Bitmap b = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
            p.render(b, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY);
            p.close();
            b.recycle();
            rendered++;
        }
        r.close();
        out("pdf", "ok pages=" + n + " rendered=" + rendered);
    }

    static void image(File f) throws Exception {
        String how;
        try {   // ImageDecoder (API 28), the path apps use today
            Class<?> id = Class.forName("android.graphics.ImageDecoder");
            Object src = id.getMethod("createSource", File.class).invoke(null, f);
            Class<?> srcClass = Class.forName("android.graphics.ImageDecoder$Source");
            Bitmap b = (Bitmap) id.getMethod("decodeBitmap", srcClass).invoke(null, src);
            how = "ImageDecoder " + b.getWidth() + "x" + b.getHeight();
            b.recycle();
        } catch (java.lang.reflect.InvocationTargetException e) {
            how = "ImageDecoder error " + e.getCause();
        }
        Bitmap b2 = BitmapFactory.decodeFile(f.getPath());
        out("image", "ok " + how + "; BitmapFactory " + (b2 == null ? "null" : b2.getWidth() + "x" + b2.getHeight()));
    }

    static void exif(File f) throws Exception {
        ExifInterface e = new ExifInterface(f.getPath());
        out("exif", "ok make=" + e.getAttribute(ExifInterface.TAG_MAKE) + " datetime=" + e.getAttribute(ExifInterface.TAG_DATETIME));
    }

    static void meta(File f) throws Exception {
        // an fd, as apps do: a path would be opened by mediaserver with its own permissions
        java.io.FileInputStream in = new java.io.FileInputStream(f);
        MediaMetadataRetriever m = new MediaMetadataRetriever();
        m.setDataSource(in.getFD());
        String dur = m.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION);
        String mime = m.extractMetadata(MediaMetadataRetriever.METADATA_KEY_MIMETYPE);
        Bitmap fr = m.getFrameAtTime(1000000);
        out("meta", "ok mime=" + mime + " duration_ms=" + dur + " frame=" + (fr == null ? "none" : fr.getWidth() + "x" + fr.getHeight()));
        m.release();
        in.close();
    }

    static void extract(File f) throws Exception {
        java.io.FileInputStream in = new java.io.FileInputStream(f);
        MediaExtractor x = new MediaExtractor();
        x.setDataSource(in.getFD());
        StringBuilder t = new StringBuilder();
        for (int i = 0; i < x.getTrackCount(); i++) {
            MediaFormat fmt = x.getTrackFormat(i);
            t.append(i == 0 ? "" : ",").append(fmt.getString(MediaFormat.KEY_MIME));
            x.selectTrack(i);
        }
        ByteBuffer buf = ByteBuffer.allocate(4 << 20);
        int samples = 0;
        while (samples < 2000 && x.readSampleData(buf, 0) >= 0) { samples++; x.advance(); }
        x.release();
        in.close();
        out("extract", "ok tracks=" + t + " samples=" + samples);
    }

    // a phone has no Ethernet: Android's Ethernet service claims the Wi-Fi card (eth2) at boot,
    // before virt_wifi takes it over, and keeps a stale "Ethernet CONNECTED" network otherwise.
    // EthernetManager.setEthernetEnabled(false) (API 33), by reflection, with the system context.
    static void ethernetOff() {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object ctx = at.getMethod("getSystemContext").invoke(at.getMethod("currentActivityThread").invoke(null));
            Object em = ctx.getClass().getMethod("getSystemService", String.class).invoke(ctx, "ethernet");
            em.getClass().getMethod("setEthernetEnabled", boolean.class).invoke(em, false);
            out("ethernet-off", "ok");
        } catch (Throwable e) {
            out("ethernet-off", "error " + (e.getCause() != null ? e.getCause() : e));
        }
    }

    static void run(String mode, File f) {
        try {
            switch (mode) {
                case "pdf": pdf(f); break;
                case "image": image(f); break;
                case "exif": exif(f); break;
                case "meta": meta(f); break;
                case "extract": extract(f); break;
                default: out(mode, "error unknown mode");
            }
        } catch (Throwable e) {
            out(mode, "error " + e);
        }
    }

    public static void main(String[] a) {
        if (a.length == 1 && a[0].equals("ethernet-off")) a = new String[] {"ethernet-off", "-"};
        if (a.length != 2) { System.err.println("usage: Helper pdf|image|exif|meta|extract|all FILE | ethernet-off"); System.exit(2); }
        // a system context, so APIs that ask for a Context (ExifInterface, MediaMetadataRetriever)
        // work in a plain app_process
        try {
            Class<?> lp = Class.forName("android.os.Looper");
            lp.getMethod("prepareMainLooper").invoke(null);
            Class<?> at = Class.forName("android.app.ActivityThread");
            at.getMethod("systemMain").invoke(null);
        } catch (Throwable e) {
            System.err.println("FILIA-HELPER note=no-system-context " + e);
        }
        if (a[0].equals("ethernet-off")) { ethernetOff(); return; }
        File f = new File(a[1]);
        String n = f.getName().toLowerCase();
        if (!a[0].equals("all")) { run(a[0], f); return; }
        if (n.endsWith(".pdf")) run("pdf", f);
        if (n.matches(".*\\.(png|webp|heic|heif|avif|jpe?g|gif|bmp)$")) { run("image", f); run("exif", f); }
        if (n.matches(".*\\.(mp4|m4a|mkv|webm|3gp|mp3|flac|ogg|wav|aac|heic|avif)$")) { run("meta", f); run("extract", f); }
    }
}
