package com.blurpsuite.ui;

import burp.ITab;
import com.blurpsuite.extensions.ExtensionManager;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Extension manager panel with a live output console. */
public final class ExtensionsPanel extends JPanel {
    private static final long serialVersionUID = 1L;
    private static final String[] COLUMNS = {"Name", "Language", "Path", "Status"};

    private final transient ExtensionManager manager;
    private final transient TabHost tabHost;
    private final transient PrintStream stdout;
    private final transient PrintStream stderr;
    private final DefaultTableModel model = new DefaultTableModel(COLUMNS, 0) {
        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final JTable table = new JTable(model);
    private final JButton loadJava = new JButton("Load Java extension");
    private final JButton loadPython = new JButton("Load Python extension");
    private final JButton unload = new JButton("Unload selected");
    private final transient List<ExtensionManager.LoadedExtension> rows = new ArrayList<>();
    private final JTextArea console;

    public ExtensionsPanel(ExtensionManager manager, TabHost tabHost,
                           PrintStream stdout, PrintStream stderr, JTextArea console) {
        this.manager = manager;
        this.tabHost = tabHost;
        this.stdout = stdout;
        this.stderr = stderr;
        this.console = console;
        setLayout(new BorderLayout(10, 10));
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
        actions.add(loadJava);
        actions.add(loadPython);
        actions.add(unload);
        actions.add(new JLabel("<html>Extensions run with the Blurp <code>burp.*</code> API.</html>"));

        table.setRowHeight(22);
        table.getColumnModel().getColumn(2).setPreferredWidth(360);
        console.setEditable(false);
        console.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table), new JScrollPane(console));
        split.setResizeWeight(0.4);
        add(actions, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);

        loadJava.addActionListener(e -> load(true));
        loadPython.addActionListener(e -> load(false));
        unload.addActionListener(e -> unloadSelected());
        new Timer(1000, e -> refresh()).start();
        refresh();
    }

    private void load(boolean java) {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(java ? "Select a Java extension" : "Select a Python extension");
        if (java) {
            chooser.setFileSelectionMode(JFileChooser.FILES_AND_DIRECTORIES);
            chooser.setFileFilter(new FileNameExtensionFilter(
                    "Java extensions (JAR, class file or class directory)", "jar", "class"));
        } else {
            chooser.setFileFilter(new FileNameExtensionFilter("Python extensions", "py"));
        }
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path path = chooser.getSelectedFile().toPath();
        setActionsEnabled(false);
        new SwingWorker<ExtensionManager.LoadedExtension, Void>() {
            @Override
            protected ExtensionManager.LoadedExtension doInBackground() throws Exception {
                return java ? manager.loadJava(path) : manager.loadPython(path);
            }

            @Override
            protected void done() {
                try {
                    ExtensionManager.LoadedExtension extension = get();
                    for (ITab tab : extension.callbacks().suiteTabs()) {
                        tabHost.addExtensionTab(tab);
                    }
                    stdout.println("[ui] loaded " + extension.type() + " extension '"
                            + extension.name() + "'");
                } catch (Exception e) {
                    Throwable cause = e.getCause() == null ? e : e.getCause();
                    stderr.println("[ui] failed to load " + path + ": " + cause);
                    JOptionPane.showMessageDialog(ExtensionsPanel.this,
                            "Cannot load extension:\n" + cause.getMessage(),
                            "Blurp Suite", JOptionPane.ERROR_MESSAGE);
                } finally {
                    setActionsEnabled(true);
                    refresh();
                }
            }
        }.execute();
    }

    private void unloadSelected() {
        int row = table.getSelectedRow();
        if (row < 0 || row >= rows.size()) {
            return;
        }
        ExtensionManager.LoadedExtension target = rows.get(row);
        setActionsEnabled(false);
        new SwingWorker<Boolean, Void>() {
            @Override
            protected Boolean doInBackground() {
                return manager.unload(target);
            }

            @Override
            protected void done() {
                try {
                    if (!get()) {
                        JOptionPane.showMessageDialog(ExtensionsPanel.this,
                                "Extension was already unloaded.",
                                "Blurp Suite", JOptionPane.INFORMATION_MESSAGE);
                    }
                } catch (Exception e) {
                    Throwable cause = e.getCause() == null ? e : e.getCause();
                    stderr.println("[ui] failed to unload " + target.name() + ": " + cause);
                } finally {
                    setActionsEnabled(true);
                    refresh();
                }
            }
        }.execute();
    }

    private void setActionsEnabled(boolean enabled) {
        loadJava.setEnabled(enabled);
        loadPython.setEnabled(enabled);
        unload.setEnabled(enabled);
    }

    private void refresh() {
        String selected = selectedName();
        rows.clear();
        rows.addAll(manager.list());
        model.setRowCount(0);
        for (ExtensionManager.LoadedExtension extension : rows) {
            model.addRow(new Object[]{extension.name(), extension.type(),
                    extension.path().toAbsolutePath(),
                    extension.isUnloaded() ? "Unloaded" : "Active"});
        }
        if (selected != null) {
            for (int row = 0; row < model.getRowCount(); row++) {
                if (selected.equals(String.valueOf(model.getValueAt(row, 0)))) {
                    table.setRowSelectionInterval(row, row);
                    break;
                }
            }
        }
    }

    private String selectedName() {
        int row = table.getSelectedRow();
        if (row < 0 || row >= model.getRowCount()) {
            return null;
        }
        return String.valueOf(model.getValueAt(row, 0));
    }
}
