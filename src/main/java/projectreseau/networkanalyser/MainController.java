package projectreseau.networkanalyser;

import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.scene.layout.HBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import projectreseau.networkanalyser.model.Packet;
import projectreseau.networkanalyser.service.HexDumpParser;
import projectreseau.networkanalyser.ui.PacketTreeBuilder;
import projectreseau.networkanalyser.ui.PacketViewModel;

import java.io.File;
import java.util.List;
import java.util.stream.Collectors;

public class MainController {

    @FXML private MenuBar menuBar;
    @FXML private TableView<PacketViewModel> tableViewFrame;
    @FXML private TableColumn<PacketViewModel, Integer> numCol;
    @FXML private TableColumn<PacketViewModel, String> timeCol;
    @FXML private TableColumn<PacketViewModel, String> srcCol;
    @FXML private TableColumn<PacketViewModel, String> destCol;
    @FXML private TableColumn<PacketViewModel, String> protocolCol;
    @FXML private TableColumn<PacketViewModel, Integer> lengthCol;
    @FXML private TableColumn<PacketViewModel, String> infoCol;

    @FXML private TreeView<String> treeView;
    @FXML private TextArea hexView;
    @FXML private Label statusLabel;
    @FXML private HBox statusBar;

    private Stage stage;
    private final ObservableList<PacketViewModel> packetList = FXCollections.observableArrayList();

    public void setStage(Stage stage) {
        this.stage = stage;
    }

    public MenuBar getMenuBar() {
        return menuBar;
    }

    @FXML
    public void initialize() {
        numCol.setCellValueFactory(new PropertyValueFactory<>("id"));
        timeCol.setCellValueFactory(new PropertyValueFactory<>("time"));
        srcCol.setCellValueFactory(new PropertyValueFactory<>("src"));
        destCol.setCellValueFactory(new PropertyValueFactory<>("dest"));
        protocolCol.setCellValueFactory(new PropertyValueFactory<>("protocol"));
        lengthCol.setCellValueFactory(new PropertyValueFactory<>("length"));
        infoCol.setCellValueFactory(new PropertyValueFactory<>("info"));

        tableViewFrame.setItems(packetList);

        tableViewFrame.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal != null) {
                showPacketDetails(newVal.getPacket());
            } else {
                treeView.setRoot(null);
                hexView.setText("");
            }
        });
    }

    @FXML
    protected void menuOpenOnClick() {
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Open Network Frame File");
        fileChooser.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("Text Files", "*.txt"),
                new FileChooser.ExtensionFilter("All Files", "*.*"));
        File packetFile = fileChooser.showOpenDialog(stage);

        if (packetFile != null) {
            loadPackets(packetFile);
        }
    }

    private void loadPackets(File file) {
        if (statusLabel != null) statusLabel.setText("Loading " + file.getName() + "...");

        Task<List<Packet>> task = new Task<>() {
            @Override
            protected List<Packet> call() throws Exception {
                HexDumpParser parser = new HexDumpParser();
                return parser.parse(file);
            }
        };

        task.setOnSucceeded(e -> {
            List<Packet> packets = task.getValue();
            packetList.clear();
            packetList.addAll(packets.stream().map(PacketViewModel::new).collect(Collectors.toList()));
            if (statusLabel != null) statusLabel.setText("Loaded " + packets.size() + " packets from " + file.getName());
        });

        task.setOnFailed(e -> {
            if (statusLabel != null) statusLabel.setText("Failed to load file.");
            Throwable ex = task.getException();
            ex.printStackTrace();
            Alert alert = new Alert(Alert.AlertType.ERROR, "Error loading file: " + ex.getMessage());
            alert.showAndWait();
        });

        new Thread(task).start();
    }

    private void showPacketDetails(Packet packet) {
        // Tree View
        treeView.setRoot(PacketTreeBuilder.build(packet));
        treeView.setShowRoot(false);

        // Hex View
        hexView.setText(formatHexDump(packet.getData()));
    }

    private String formatHexDump(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i += 16) {
            sb.append(String.format("%08x  ", i));

            for (int j = 0; j < 16; j++) {
                if (i + j < data.length) {
                    sb.append(String.format("%02x ", data[i + j]));
                } else {
                    sb.append("   ");
                }
                if (j == 7) sb.append(" ");
            }

            sb.append("  ");

            for (int j = 0; j < 16; j++) {
                if (i + j < data.length) {
                    char c = (char) (data[i + j] & 0xFF);
                    if (c >= 32 && c <= 126) {
                        sb.append(c);
                    } else {
                        sb.append(".");
                    }
                }
            }
            sb.append("\n");
        }
        return sb.toString();
    }

    @FXML
    protected void menuExportOnClick() {
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Export to Text");
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Text Files", "*.txt"));
        File file = fileChooser.showSaveDialog(stage);

        if (file != null) {
            exportPackets(file);
        }
    }

    private void exportPackets(File file) {
        if (statusLabel != null) statusLabel.setText("Exporting...");

        Task<Void> task = new Task<>() {
            @Override
            protected Void call() throws Exception {
                try (java.io.PrintWriter writer = new java.io.PrintWriter(file)) {
                    for (PacketViewModel pvm : packetList) {
                        Packet packet = pvm.getPacket();
                        TreeItem<String> root = PacketTreeBuilder.build(packet);
                        dumpTree(writer, root, "");
                        writer.println();
                        writer.println("--------------------------------------------------");
                        writer.println();
                    }
                }
                return null;
            }
        };

        task.setOnSucceeded(e -> {
            if (statusLabel != null) statusLabel.setText("Export completed.");
            Alert alert = new Alert(Alert.AlertType.INFORMATION, "Export completed successfully.");
            alert.showAndWait();
        });

        task.setOnFailed(e -> {
            if (statusLabel != null) statusLabel.setText("Export failed.");
            Throwable ex = task.getException();
            ex.printStackTrace();
            Alert alert = new Alert(Alert.AlertType.ERROR, "Export failed: " + ex.getMessage());
            alert.showAndWait();
        });

        new Thread(task).start();
    }

    private void dumpTree(java.io.PrintWriter writer, TreeItem<String> item, String indent) {
        writer.println(indent + item.getValue());
        for (TreeItem<String> child : item.getChildren()) {
            dumpTree(writer, child, indent + "    ");
        }
    }

    @FXML
    protected void menuExitOnClick() {
        if (stage != null) stage.close();
    }
}
