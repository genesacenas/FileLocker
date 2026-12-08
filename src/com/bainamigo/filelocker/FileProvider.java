package com.bainamigo.filelocker;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.webkit.MimeTypeMap;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * Serves decrypted viewing copies to the viewer app the owner picked.
 *
 * Framework-only stand-in for the support-library FileProvider:
 * exported=false, and every open still needs the per-URI read grant
 * the activity attaches to its VIEW intent. Only files inside the
 * app's own cache "view" directory are served — a requested name is
 * reduced to its last segment and canonical-checked against that
 * directory, so no path can climb out of it. Copies served here are
 * wiped by MainActivity on lock, on return from the viewer, and on
 * every cold start.
 */
public class FileProvider extends ContentProvider {

    @Override public boolean onCreate() { return true; }

    private File resolve(Uri uri) throws FileNotFoundException {
        String name = uri.getLastPathSegment();
        if (name == null) throw new FileNotFoundException("no file named");
        File dir = new File(getContext().getCacheDir(), "view");
        File f = new File(dir, name);
        try {
            String want = dir.getCanonicalPath() + File.separator;
            if (!f.getCanonicalPath().startsWith(want)) {
                throw new FileNotFoundException("outside view dir");
            }
        } catch (java.io.IOException e) {
            throw new FileNotFoundException("path check failed");
        }
        if (!f.exists()) throw new FileNotFoundException("gone");
        return f;
    }

    @Override public ParcelFileDescriptor openFile(Uri uri, String mode)
            throws FileNotFoundException {
        if (!"r".equals(mode)) throw new FileNotFoundException("read only");
        return ParcelFileDescriptor.open(resolve(uri), ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override public String getType(Uri uri) {
        String name = uri.getLastPathSegment();
        if (name != null) {
            int dot = name.lastIndexOf('.');
            if (dot > 0) {
                String t = MimeTypeMap.getSingleton()
                        .getMimeTypeFromExtension(name.substring(dot + 1).toLowerCase());
                if (t != null) return t;
            }
        }
        return "application/octet-stream";
    }

    @Override public Cursor query(Uri uri, String[] p, String s, String[] sa, String so) { return null; }
    @Override public Uri insert(Uri uri, ContentValues v) { return null; }
    @Override public int delete(Uri uri, String s, String[] sa) { return 0; }
    @Override public int update(Uri uri, ContentValues v, String s, String[] sa) { return 0; }
}
