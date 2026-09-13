function toggleSidebar() {
    const sidebar = document.getElementById("sidebar");

    if (sidebar) {
        sidebar.classList.toggle("open");
    }
}


function confirmDelete(namaBarang) {
    return confirm(
        "Yakin ingin menghapus barang \"" +
        namaBarang +
        "\"?"
    );
}